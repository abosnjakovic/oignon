# Tor Lifecycle Takeover Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** rustor starts Tor when absent, adopts and owns a running one, stops it on quit or `t`, keeps the Wi-Fi proxy in lockstep, and shows a verified external IP.

**Architecture:** New `daemon.rs` owns the Tor process (spawn/adopt/SIGTERM) plus the check.torproject.org fetch, shelling out to `pgrep`/`kill`/`curl` in the same style `proxy.rs` shells to `networksetup`. `main.rs` drops the port-check gate: it spawns/adopts before the TUI, and the existing reconnect loop performs the first connect. Verify results arrive over an `mpsc` as a new `select!` branch.

**Tech Stack:** Rust, tokio (incl. `tokio::process`), ratatui. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-08-14-tor-lifecycle-design.md`

## Global Constraints

- No new dependencies; system interaction via `pgrep`, `kill`, `curl`, `networksetup` subprocesses.
- Tor is always a child or owned pid — never spawn with `--runasdaemon`.
- Every stop path: proxy off **then** Tor stop (dead Tor behind an enabled proxy kills the network).
- This repo uses GitButler: commit with `but commit -b tor-lifecycle -m "<msg>" <ids>`, IDs from `but diff`. Plain `git commit` is blocked by a hook.
- Run tests with `cargo test`; spawn/kill paths are manual e2e (Task 4 checklist).

---

### Task 1: `daemon.rs` — process ownership and parsers

**Files:**
- Create: `src/daemon.rs`
- Modify: `src/main.rs:1-4` (add `mod daemon;`)

**Interfaces:**
- Consumes: nothing from the codebase.
- Produces (used by Task 3):
  - `pub enum Daemon { Spawned(tokio::process::Child), Adopted(u32) }`
  - `pub fn find_running() -> anyhow::Result<Option<u32>>`
  - `pub fn valid_country(s: &str) -> Option<String>`
  - `pub fn start(country: Option<&str>) -> anyhow::Result<Daemon>`
  - `impl Daemon { pub async fn stop(self) -> anyhow::Result<()> }`
  - `pub async fn fetch_external_ip() -> Option<String>`
  - `pub fn parse_check_ip(body: &str) -> Option<String>` and `pub fn parse_pgrep(output: &str) -> Option<u32>` (public for tests)

- [ ] **Step 1: Create `src/daemon.rs` with failing tests only**

```rust
use anyhow::{bail, Context, Result};
use std::time::Duration;
use tokio::process::{Child, Command};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pgrep_first_pid_wins() {
        assert_eq!(parse_pgrep("123\n456\n"), Some(123));
    }

    #[test]
    fn pgrep_empty_or_garbage_is_none() {
        assert_eq!(parse_pgrep(""), None);
        assert_eq!(parse_pgrep("abc\n"), None);
    }

    #[test]
    fn country_codes_normalise_to_lowercase() {
        assert_eq!(valid_country("DE"), Some("de".to_string()));
        assert_eq!(valid_country("se"), Some("se".to_string()));
    }

    #[test]
    fn bad_country_codes_are_rejected() {
        assert_eq!(valid_country("deu"), None);
        assert_eq!(valid_country("d1"), None);
        assert_eq!(valid_country(""), None);
    }

    #[test]
    fn check_ip_extracts_the_tor_exit_ip() {
        assert_eq!(
            parse_check_ip(r#"{"IsTor":true,"IP":"192.42.116.68"}"#),
            Some("192.42.116.68".to_string())
        );
    }

    /// `IsTor:false` means the request did NOT go through Tor — showing
    /// that IP would falsely imply traffic is torified.
    #[test]
    fn check_ip_rejects_non_tor_responses() {
        assert_eq!(parse_check_ip(r#"{"IsTor":false,"IP":"203.0.113.9"}"#), None);
    }

    #[test]
    fn check_ip_rejects_garbage() {
        assert_eq!(parse_check_ip(""), None);
        assert_eq!(parse_check_ip("<html>captive portal</html>"), None);
    }
}
```

Add `mod daemon;` after `mod control;` in `src/main.rs`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test daemon`
Expected: compile error — `parse_pgrep`, `valid_country`, `parse_check_ip` not found.

- [ ] **Step 3: Implement the module (above the tests module)**

```rust
/// A Tor process rustor owns. Spawned children are reaped on stop;
/// adopted daemons are managed by pid alone.
pub enum Daemon {
    Spawned(Child),
    Adopted(u32),
}

/// First pid in `pgrep` output.
pub fn parse_pgrep(output: &str) -> Option<u32> {
    output.lines().next()?.trim().parse().ok()
}

/// Pid of a running `tor`, if any. `pgrep` exits 1 for "no match" —
/// that is `Ok(None)`, not an error.
pub fn find_running() -> Result<Option<u32>> {
    let out = std::process::Command::new("pgrep")
        .args(["-x", "tor"])
        .output()
        .context("running pgrep")?;
    if !out.status.success() {
        return Ok(None);
    }
    Ok(parse_pgrep(&String::from_utf8_lossy(&out.stdout)))
}

/// Validate and normalise a 2-letter country code.
pub fn valid_country(s: &str) -> Option<String> {
    (s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
        .then(|| s.to_ascii_lowercase())
}

/// Spawn Tor as a child process — never `--runasdaemon`, quitting rustor
/// must take Tor down. `kill_on_drop` is the panic backstop.
pub fn start(country: Option<&str>) -> Result<Daemon> {
    let home = std::env::var("HOME").context("HOME not set")?;
    let torrc = format!("{home}/.config/tor/torrc");
    if !std::path::Path::new(&torrc).exists() {
        bail!("no torrc at {torrc}");
    }
    let mut cmd = Command::new("tor");
    cmd.args(["-f", &torrc])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    if let Some(cc) = country {
        cmd.args(["--ExitNodes", &format!("{{{cc}}}")]);
    }
    let child = cmd.spawn().context("spawning tor (is it installed?)")?;
    Ok(Daemon::Spawned(child))
}

impl Daemon {
    /// SIGTERM, wait up to 5 s for a clean exit, then SIGKILL.
    /// SIGTERM is best-effort: a Tor that already died is success.
    pub async fn stop(self) -> Result<()> {
        match self {
            Daemon::Spawned(mut child) => {
                let Some(pid) = child.id() else { return Ok(()) };
                let _ = sigterm(pid).await;
                if tokio::time::timeout(Duration::from_secs(5), child.wait()).await.is_err() {
                    child.kill().await.context("SIGKILL after timeout")?;
                }
                Ok(())
            }
            Daemon::Adopted(pid) => {
                let _ = sigterm(pid).await;
                for _ in 0..10 {
                    if !alive(pid).await {
                        return Ok(());
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                let status = Command::new("kill")
                    .args(["-9", &pid.to_string()])
                    .status()
                    .await
                    .context("running kill -9")?;
                if !status.success() {
                    bail!("kill -9 {pid} failed");
                }
                Ok(())
            }
        }
    }
}

async fn sigterm(pid: u32) -> Result<()> {
    let status = Command::new("kill").arg(pid.to_string()).status().await.context("running kill")?;
    if !status.success() {
        bail!("kill {pid} failed");
    }
    Ok(())
}

/// `kill -0` probes liveness without sending a signal.
async fn alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The verified external IP as seen through Tor, or None on any failure.
pub async fn fetch_external_ip() -> Option<String> {
    let out = Command::new("curl")
        .args([
            "-s",
            "--max-time",
            "30",
            "--socks5-hostname",
            "127.0.0.1:9050",
            "https://check.torproject.org/api/ip",
        ])
        .output()
        .await
        .ok()?;
    parse_check_ip(&String::from_utf8_lossy(&out.stdout))
}

/// Extract the IP from `{"IsTor":true,"IP":"1.2.3.4"}`.
pub fn parse_check_ip(body: &str) -> Option<String> {
    if !body.contains("\"IsTor\":true") {
        return None;
    }
    let (_, rest) = body.split_once("\"IP\":\"")?;
    let (ip, _) = rest.split_once('"')?;
    Some(ip.to_string())
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test`
Expected: all pass including the 7 new daemon tests. (`Daemon`, `start`, `stop`, `find_running`, `fetch_external_ip` will warn as dead code until Task 3 — fine.)

- [ ] **Step 5: Commit**

Run `but diff`, take the IDs for `src/daemon.rs` and `src/main.rs`, then:

```bash
but commit -b tor-lifecycle -m "feat: daemon module owning the tor process" <ids>
```

---

### Task 2: verified-IP display and `t` in help

**Files:**
- Modify: `src/app.rs:36-53` (`App` struct)
- Modify: `src/ui.rs` (`render_header`, `HELP`, `render_footer`)
- Modify: `README.md` (keys table rows only; full rewrite is Task 4)

**Interfaces:**
- Consumes: nothing from Task 1.
- Produces: `App.external_ip: Option<String>`, `App.verifying: bool` — Task 3 sets them.

- [ ] **Step 1: Add the fields**

In `src/app.rs`, `App` struct, after `pub show_help: bool,`:

```rust
    /// Exit IP confirmed via check.torproject.org, through Tor itself.
    pub external_ip: Option<String>,
    /// A verify fetch is in flight.
    pub verifying: bool,
```

- [ ] **Step 2: Render the IP in the header**

In `src/ui.rs` `render_header`, change the `let line = Line::from(vec![...]);` construction to build a mutable vec and append the IP spans before creating the line:

```rust
    let mut spans = vec![
        Span::styled(tor_text, tor_style),
        Span::raw("  │  "),
        Span::styled(proxy, if app.proxy_on { Style::default().fg(Color::Green) } else { Style::default().fg(Color::DarkGray) }),
        Span::raw("  │  exit: "),
        Span::styled(exit, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw("  want: "),
        Span::styled(want.to_string(), Style::default().add_modifier(Modifier::BOLD)),
        Span::styled(strict, Style::default().fg(Color::Yellow)),
    ];
    if app.verifying {
        spans.push(Span::raw("  ip: "));
        spans.push(Span::styled("verifying…", Style::default().fg(Color::DarkGray)));
    } else if let Some(ip) = &app.external_ip {
        spans.push(Span::raw("  ip: "));
        spans.push(Span::styled(ip.clone(), Style::default().fg(Color::Green)));
    }
    let line = Line::from(spans);
```

- [ ] **Step 3: Help overlay and footer gain `t`**

In `src/ui.rs`, `HELP` const — insert after the `("s", ...)` entry:

```rust
    ("t", "start / stop Tor"),
```

In `render_footer`, the hint string becomes:

```rust
            "q quit  e exit country  n new circuit  p toggle proxy  s strict  t tor  ? help",
```

In `README.md` keys table, add after the `s` row:

```markdown
| `t` | start / stop Tor |
```

- [ ] **Step 4: Verify**

Run: `cargo test`
Expected: compiles clean, all tests pass.

- [ ] **Step 5: Commit**

Run `but diff`, take the IDs for `src/app.rs`, `src/ui.rs`, `README.md`:

```bash
but commit -b tor-lifecycle -m "feat: verified exit IP in header; t keybind docs" <ids>
```

---

### Task 3: lifecycle wiring in `main.rs`

**Files:**
- Modify: `src/main.rs` (whole `main` and `run`, `handle_key`, `handle_picker_key`)

**Interfaces:**
- Consumes: everything Task 1 produces; `App.external_ip`/`App.verifying` from Task 2; existing `proxy::set_enabled`, `proxy::is_enabled`, `App::on_reconnect`, `read_exit_conf`.
- Produces: final binary behavior; nothing downstream.

- [ ] **Step 1: Rewrite `main`**

Replace the whole `main` function (the port-check gate goes away):

```rust
#[tokio::main]
async fn main() -> Result<()> {
    let country = match std::env::args().nth(1) {
        Some(arg) => match daemon::valid_country(&arg) {
            Some(cc) => Some(cc),
            None => {
                eprintln!("usage: rustor [country-code]   (2 letters, e.g. `rustor de`)");
                std::process::exit(2);
            }
        },
        None => None,
    };

    // Adopt a running Tor, else spawn our own — both end up owned.
    let daemon = match daemon::find_running() {
        Ok(Some(pid)) => Daemon::Adopted(pid),
        Ok(None) => match daemon::start(country.as_deref()) {
            Ok(d) => d,
            Err(error) => {
                eprintln!("starting tor: {error:#}");
                std::process::exit(1);
            }
        },
        Err(error) => {
            eprintln!("checking for tor: {error:#}");
            std::process::exit(1);
        }
    };

    let mut terminal = ratatui::init();
    let result = run(&mut terminal, Some(daemon), country).await;
    ratatui::restore();

    // Shutdown after terminal restore so failures print normally.
    // Proxy off first: a dead Tor behind an enabled proxy kills the network.
    if let Err(error) = proxy::set_enabled(false) {
        eprintln!("proxy off: {error:#}");
    }
    match result {
        Ok(Some(daemon)) => {
            if let Err(error) = daemon.stop().await {
                eprintln!("stopping tor: {error:#}");
            }
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(error) => Err(error),
    }
}
```

Imports: add `use daemon::Daemon;` next to the existing `use` lines.

- [ ] **Step 2: Rewrite `run`'s setup and loop**

Replace `run` down to (not including) `fill_relay_cache`:

```rust
async fn run(
    terminal: &mut ratatui::DefaultTerminal,
    mut daemon: Option<Daemon>,
    country: Option<String>,
) -> Result<Option<Daemon>> {
    let mut app = App {
        proxy_on: proxy::is_enabled().unwrap_or(false),
        status: Some("waiting for tor…".into()),
        ..Default::default()
    };

    // The reconnect loop performs the first connect — a just-spawned Tor
    // is not listening yet, so starting Down unifies both paths.
    let mut conn = Conn::down_now();
    let mut events = mpsc::channel(1).1;

    // ponytail: last write wins if verify triggers overlap; a stale result
    // shows for one fetch window at most. Track a generation if it bites.
    let (verify_tx, mut verify_rx) = mpsc::channel::<Option<String>>(4);

    let mut keys = EventStream::new();
    let mut tick = interval(Duration::from_millis(100));

    while !app.quit {
        terminal.draw(|frame| ui::render(frame, &app))?;

        tokio::select! {
            Some(Ok(event)) = keys.next() => {
                if let Event::Key(key) = event
                    && key.kind == KeyEventKind::Press {
                        handle_key(key.code, &mut app, &mut conn, &mut daemon, &country, &verify_tx).await;
                    }
            }
            // Guarded to `Up`: while `Down`, `events` is a closed placeholder
            // that yields None forever, which would spin the loop. While `Up`, a
            // None means the reader task exited — the control connection dropped
            // with no command in flight — so we must surface it, or a Tor that
            // dies while the user is idle would leave the header reading
            // "connected" indefinitely.
            maybe_event = events.recv(), if matches!(conn, Conn::Up(_)) => {
                match maybe_event {
                    Some(event) => {
                        let is_circ = matches!(event, TorEvent::Circ { .. });
                        app.apply(event);
                        if is_circ
                            && let Err(message) = fill_relay_cache(&mut app, &mut conn).await {
                                app.status = Some(message);
                            }
                    }
                    None => {
                        conn = Conn::down_now();
                        app.connected = false;
                        app.status = Some("control connection closed".into());
                    }
                }
            }
            Some(result) = verify_rx.recv() => {
                app.verifying = false;
                if result.is_none() {
                    app.status = Some("exit IP verify failed".into());
                }
                app.external_ip = result;
            }
            _ = tick.tick() => {
                // Retry only while a daemon exists — a deliberately stopped
                // Tor must not trigger reconnect spam.
                if daemon.is_some()
                    && let Conn::Down { retry_at, backoff } = conn {
                        app.connected = false;
                        if Instant::now() >= retry_at {
                            match connect(CONTROL_ADDR).await {
                                Ok((mut control, new_events)) => {
                                    app.on_reconnect();
                                    app.connected = true;
                                    app.status = None;
                                    read_exit_conf(&mut app, &mut control).await;
                                    // Proxy follows Tor: on once connected.
                                    if let Err(error) = proxy::set_enabled(true) {
                                        app.status = Some(error.to_string());
                                    }
                                    app.proxy_on = proxy::is_enabled().unwrap_or(app.proxy_on);
                                    spawn_verify(&mut app, &verify_tx);
                                    conn = Conn::Up(control);
                                    events = new_events;
                                }
                                Err(error) => {
                                    app.status = Some(format!("reconnect failed: {error}"));
                                    conn = Conn::backed_off(backoff);
                                }
                            }
                        }
                    }
            }
        }
    }
    Ok(daemon)
}

/// Kick off an external IP check through Tor. The result arrives on the
/// verify channel; the fetch itself never blocks the render loop.
fn spawn_verify(app: &mut App, tx: &mpsc::Sender<Option<String>>) {
    app.verifying = true;
    app.external_ip = None;
    let tx = tx.clone();
    tokio::spawn(async move {
        let _ = tx.send(daemon::fetch_external_ip().await).await;
    });
}
```

- [ ] **Step 3: Extend `handle_key` and `handle_picker_key`**

New signatures (verify sender and daemon thread through):

```rust
async fn handle_key(
    code: KeyCode,
    app: &mut App,
    conn: &mut Conn,
    daemon: &mut Option<Daemon>,
    country: &Option<String>,
    verify_tx: &mpsc::Sender<Option<String>>,
) {
    if app.focus == Focus::Picker {
        handle_picker_key(code, app, conn, verify_tx).await;
        return;
    }
    // Help swallows the next keypress — any key closes it, including `?`.
    if app.show_help {
        app.show_help = false;
        return;
    }
    match code {
        KeyCode::Char('q') | KeyCode::Esc => app.quit = true,
        KeyCode::Char('e') => {
            app.focus = Focus::Picker;
            app.picker.query.clear();
            app.picker.selected = 0;
        }
        KeyCode::Char('n') => {
            if command(app, conn, "SIGNAL NEWNYM", "new circuit requested").await {
                spawn_verify(app, verify_tx);
            }
        }
        KeyCode::Char('s') => {
            let strict = !app.strict;
            let cmd = format!("SETCONF StrictNodes={}", if strict { 1 } else { 0 });
            if command(app, conn, &cmd, if strict { "strict exits on" } else { "strict exits off" }).await {
                app.strict = strict;
            }
        }
        KeyCode::Char('p') => {
            let target = !app.proxy_on;
            match proxy::set_enabled(target) {
                Ok(()) => app.status = None,
                Err(error) => app.status = Some(error.to_string()),
            }
            // Re-read rather than assume the write took effect.
            app.proxy_on = proxy::is_enabled().unwrap_or(app.proxy_on);
        }
        KeyCode::Char('t') => match daemon.take() {
            Some(d) => {
                // Proxy off FIRST — never leave it pointing at a dead Tor.
                if let Err(error) = proxy::set_enabled(false) {
                    app.status = Some(error.to_string());
                }
                app.proxy_on = proxy::is_enabled().unwrap_or(false);
                app.on_reconnect();
                app.connected = false;
                app.external_ip = None;
                app.verifying = false;
                *conn = Conn::down_now();
                // ponytail: stop() can block the render loop up to 5 s if Tor
                // ignores SIGTERM; move to a task if it ever stutters.
                app.status = Some(match d.stop().await {
                    Ok(()) => "tor stopped — t starts it".into(),
                    Err(error) => format!("stopping tor: {error}"),
                });
            }
            None => match daemon::start(country.as_deref()) {
                Ok(d) => {
                    *daemon = Some(d);
                    app.status = Some("starting tor…".into());
                    *conn = Conn::down_now();
                }
                Err(error) => app.status = Some(format!("starting tor: {error}")),
            },
        },
        KeyCode::Char('?') => app.show_help = true,
        _ => {}
    }
}
```

`handle_picker_key` — new signature and a verify trigger on success:

```rust
async fn handle_picker_key(
    code: KeyCode,
    app: &mut App,
    conn: &mut Conn,
    verify_tx: &mpsc::Sender<Option<String>>,
) {
```

and in its `KeyCode::Enter` arm:

```rust
        KeyCode::Enter => {
            let Some((code, name)) = matches.get(app.picker.selected).copied() else { return };
            // SETCONF alone leaves existing circuits on their old exit.
            // NEWNYM forces new streams onto new circuits.
            let set = format!("SETCONF ExitNodes={{{code}}}");
            if command(app, conn, &set, &format!("exit set to {name}")).await
                && command(app, conn, "SIGNAL NEWNYM", &format!("exit set to {name}")).await
            {
                app.exit_country = Some(code.to_string());
                spawn_verify(app, verify_tx);
            }
            app.focus = Focus::Main;
        }
```

(Note the exit-country assignment moves inside the combined success branch: previously `exit_country` was set even when NEWNYM failed.)

- [ ] **Step 4: Verify compile and tests**

Run: `cargo test`
Expected: compiles clean, all tests pass. Dead-code warnings from Task 1 are gone.

- [ ] **Step 5: Commit**

Run `but diff`, take the IDs for `src/main.rs`:

```bash
but commit -b tor-lifecycle -m "feat: rustor owns tor lifecycle; t toggle; verified exit IP" <ids>
```

---

### Task 4: README rewrite and manual e2e

**Files:**
- Modify: `README.md`

- [ ] **Step 1: Rewrite the README lifecycle sections**

Replace the intro paragraph and Run section (keys table already updated in Task 2):

- Intro: rustor **owns** Tor — starts it when absent, adopts a running one, and stops it on quit. `tor-on`/`tor-off` shell functions are no longer needed.
- Remove "rustor attaches to a Tor that is already running — it never starts or stops Tor. Start Tor first with `tor-on`."
- Run section: `cargo run` (starts Tor itself), `cargo run de` for a country. Quit stops Tor and disables the proxy.
- Keys table `q` row becomes: `quit (stops Tor, proxy off)`.
- Note the verified IP: header `ip:` field is fetched through Tor from check.torproject.org after connect and after every exit change.

- [ ] **Step 2: Manual e2e checklist**

With no Tor running (`pkill -x tor` first if needed):

1. `cargo run` — TUI opens immediately, "waiting for tor…", connects within seconds, proxy flips on, `ip:` shows `verifying…` then a green IP.
2. `t` — status "tor stopped — t starts it", proxy off (`networksetup -getsocksfirewallproxy Wi-Fi` shows Enabled: No), no reconnect spam.
3. `t` again — Tor starts, reconnects, proxy on, IP verifies.
4. `e`, pick a country — exit changes, `ip:` re-verifies to a new address.
5. `q` — terminal restored, `pgrep -x tor` empty, proxy off.
6. Start Tor externally (`tor -f ~/.config/tor/torrc --runasdaemon 1`), `cargo run` — adopts it; `q` kills it too.
7. `cargo run xx` with garbage (`cargo run d1`) — usage line, exit code 2.

Record outcomes in this plan file under a "Task 4 e2e results" heading.

## Task 4 e2e results (2026-08-14, tmux-driven)

1. Adoption: launched with a running Tor — adopted, connected, proxy on,
   IP verified. PASS (after fix below).
2. `t` stop: Tor dead, proxy `Enabled: No`, circuits cleared, no
   reconnect spam. PASS.
3. `t` start: respawned, reconnected, proxy on, new exit shown, IP
   re-verified. PASS.
4. `e` → Germany: `want: de`, NEWNYM dropped circuits, verify re-ran
   (timed out once during slow rebuild — status line reported it,
   as designed). PASS.
5. `q`: Tor dead (both adopted and spawned instances across runs),
   proxy off, terminal restored. PASS.
6. `rustor d1`: usage line, exit code 2. PASS.

Defects found by e2e, fixed in the same branch:

- Circuits built before attach never appeared (`exit: none` on adopted
  Tor) — CIRC events predate the subscription. Fixed by seeding from
  `GETINFO circuit-status` at every connect (`parse_circuit_status`).
- Every relay showed `[??]` — Nix's tor ships no GeoIP data, so
  `ip-to-country` answers 551. Fixed by downloading the Tor Project
  geoip/geoip6 databases to `~/.config/tor/` and passing `--GeoIPFile`/
  `--GeoIPv6File` when present.
- Help overlay still said "quit (Tor keeps running)" — stale after the
  ownership change. Reworded to "quit (stops Tor, proxy off)".

Known cosmetic gap: while Tor is deliberately stopped via `t`, the
header shows "DISCONNECTED — reconnecting" even though no retry runs;
the status line ("tor stopped — t starts it") tells the truth.

- [ ] **Step 3: Commit**

Run `but diff`, take the IDs for `README.md` and this plan file:

```bash
but commit -b tor-lifecycle -m "docs: readme for owned tor lifecycle; e2e results" <ids>
```
