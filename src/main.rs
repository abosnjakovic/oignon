mod app;
mod control;
mod daemon;
#[cfg(test)]
mod fake_tor;
mod geo;
mod proxy;
mod ui;

use anyhow::Result;
use app::{App, Focus, filter_countries};
use control::{
    CONTROL_ADDR, Control, Relay, Snapshot, TorEvent, connect, parse_bootstrap_phase,
    parse_circuit_status, parse_exit_conf, parse_version_warning,
};
use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind};
use daemon::Daemon;
use futures::StreamExt;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{Instant, interval};

const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// How often the consensus snapshot is retaken. The consensus itself is
/// published hourly, so anything shorter re-reads the same relays.
const SNAPSHOT_EVERY: Duration = Duration::from_secs(60 * 60);

enum Conn {
    Up(Control),
    Down {
        retry_at: Instant,
        backoff: Duration,
    },
}

impl Conn {
    fn down_now() -> Self {
        Conn::Down {
            retry_at: Instant::now(),
            backoff: Duration::from_millis(500),
        }
    }

    /// Back off, doubling up to MAX_BACKOFF.
    fn backed_off(backoff: Duration) -> Self {
        let next = (backoff * 2).min(MAX_BACKOFF);
        Conn::Down {
            retry_at: Instant::now() + backoff,
            backoff: next,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("oignon {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let (bridges, country) = match parse_args(&args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("{message}");
            eprintln!(
                "usage: oi [--bridges obfs4|snowflake] [country-code]   (e.g. `oi --bridges obfs4 de`)"
            );
            std::process::exit(2);
        }
    };

    let home = match std::env::var("HOME") {
        Ok(home) => home,
        Err(_) => {
            eprintln!("HOME not set");
            std::process::exit(1);
        }
    };
    let mut tor_bin = daemon::find_tor(&home);

    // Adopt a running Tor, else spawn our own — both end up owned. With no
    // binary anywhere, offer to install the Tor Expert Bundle first.
    let daemon = match daemon::find_running() {
        Ok(Some(pid)) => {
            // Bridges are spawn-time arguments; an adopted Tor already chose
            // how it reaches the network.
            if bridges.is_some() {
                eprintln!(
                    "--bridges needs a tor oignon starts itself; stop the running tor and restart under oignon"
                );
                std::process::exit(2);
            }
            Daemon::Adopted(pid)
        }
        Ok(None) => {
            // Only the bundle ships pluggable transports, so bridges need it
            // even when a tor from PATH will run the daemon.
            let want_pt =
                bridges.is_some() && !std::path::Path::new(&daemon::pt_dir(&home)).exists();
            if tor_bin.is_none() || want_pt {
                let reason = if tor_bin.is_none() {
                    "tor not found"
                } else {
                    "bridges need the bundle's pluggable transports"
                };
                eprint!(
                    "{reason}. Download Tor Expert Bundle {} (~18 MB) from archive.torproject.org\n  into ~/.local/share/oignon? [y/N] ",
                    daemon::BUNDLE_VERSION
                );
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
                if !line.trim().eq_ignore_ascii_case("y") {
                    eprintln!(
                        "tor is required. Install it yourself (e.g. `nix profile install nixpkgs#tor`) or answer y."
                    );
                    std::process::exit(1);
                }
                match daemon::install_tor(&home).await {
                    // A tor from PATH keeps running the daemon; it gains the
                    // bundle's GeoIP through `tor_config_args`.
                    Ok(bin) => tor_bin = tor_bin.or(Some(bin)),
                    Err(error) => {
                        eprintln!("installing tor: {error:#}");
                        std::process::exit(1);
                    }
                }
            }
            match daemon::start(
                tor_bin.as_deref().expect("resolved or installed above"),
                country.as_deref(),
                bridges.as_deref(),
            ) {
                Ok(d) => d,
                Err(error) => {
                    eprintln!("starting tor: {error:#}");
                    std::process::exit(1);
                }
            }
        }
        Err(error) => {
            eprintln!("checking for tor: {error:#}");
            std::process::exit(1);
        }
    };

    let mut terminal = ratatui::init();
    let result = run(&mut terminal, Some(daemon), country, tor_bin, bridges).await;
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

/// `oi [--bridges obfs4|snowflake] [country-code]`, in either order.
/// Returns the transport and the country, or the reason the line is wrong.
fn parse_args(args: &[String]) -> Result<(Option<String>, Option<String>), String> {
    let (mut bridges, mut country) = (None, None);
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "--bridges" {
            let name = rest.next().ok_or("--bridges needs obfs4 or snowflake")?;
            bridges = Some(
                daemon::valid_transport(name)
                    .ok_or_else(|| format!("unknown transport `{name}`"))?
                    .to_string(),
            );
        } else {
            country = Some(
                daemon::valid_country(arg)
                    .ok_or_else(|| format!("`{arg}` is not a 2-letter country code"))?,
            );
        }
    }
    Ok((bridges, country))
}

async fn run(
    terminal: &mut ratatui::DefaultTerminal,
    mut daemon: Option<Daemon>,
    country: Option<String>,
    tor_bin: Option<String>,
    bridges: Option<String>,
) -> Result<Option<Daemon>> {
    let mut app = App {
        proxy_on: proxy::is_enabled().unwrap_or(false),
        status: Some("waiting for tor…".into()),
        bridges,
        ..Default::default()
    };

    // The reconnect loop performs the first connect — a just-spawned Tor
    // is not listening yet, so starting Down unifies both paths.
    let mut conn = Conn::down_now();
    let mut events = mpsc::channel(1).1;

    // ponytail: last write wins if verify triggers overlap; a stale result
    // shows for one fetch window at most. Track a generation if it bites.
    let (verify_tx, mut verify_rx) = mpsc::channel::<Option<String>>(4);

    let (snapshot_tx, mut snapshot_rx) = mpsc::channel::<Result<Snapshot, String>>(1);
    // Pushed forward whenever one is spawned, so the connect snapshot and the
    // hourly refresh cannot overlap.
    let mut snapshot_at = Instant::now() + SNAPSHOT_EVERY;
    // Set on connect; once bootstrap reaches 100 % the tick turns the proxy on
    // and starts the exit-IP check. Before that no circuit exists: the proxy
    // would point the whole network at a dead end and the fetch would fail.
    let mut ready_due = false;

    let mut keys = EventStream::new();
    let mut tick = interval(Duration::from_millis(100));

    while !app.quit {
        terminal.draw(|frame| ui::render(frame, &app))?;

        tokio::select! {
            Some(Ok(event)) = keys.next() => {
                if let Event::Key(key) = event
                    && key.kind == KeyEventKind::Press {
                        handle_key(key.code, &mut app, &mut conn, &mut daemon, &country, &tor_bin, &verify_tx).await;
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
            Some(result) = snapshot_rx.recv() => {
                match result {
                    Ok(snapshot) => app.apply_snapshot(snapshot),
                    Err(error) => app.status = Some(format!("relay snapshot failed: {error}")),
                }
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
                                    read_status(&mut app, &mut control).await;
                                    seed_circuits(&mut app, &mut control).await;
                                    // A proxy left on by a killed oignon or a Tor that
                                    // restarted must not send traffic into one that is
                                    // still bootstrapping; the tick turns it back on.
                                    if app.proxy_on && app.bootstrap_progress < 100 {
                                        if let Err(error) = proxy::set_enabled(false) {
                                            app.status = Some(error.to_string());
                                        }
                                        app.proxy_on = proxy::is_enabled().unwrap_or(app.proxy_on);
                                    }
                                    ready_due = true;
                                    // Due now, but taken by the tick below only once
                                    // bootstrap reaches 100 %.
                                    snapshot_at = Instant::now();
                                    // A reconnect builds circuits from scratch,
                                    // so the countdown starts again here too.
                                    app.rotate_restart(Instant::now());
                                    conn = Conn::Up(control);
                                    events = new_events;
                                    // Seeded circuits arrive with no CIRC event to
                                    // trigger lookups — resolve their relays now.
                                    if let Err(message) = fill_relay_cache(&mut app, &mut conn).await {
                                        app.status = Some(message);
                                    }
                                }
                                Err(error) => {
                                    app.status = Some(format!("reconnect failed: {error}"));
                                    conn = Conn::backed_off(backoff);
                                }
                            }
                        }
                    }
                // The consensus turns over through the day, and a country can
                // lose its last exit between refreshes. Mid-bootstrap Tor has no
                // consensus yet, and an empty snapshot would refuse every country.
                if matches!(conn, Conn::Up(_))
                    && app.bootstrap_progress == 100
                    && Instant::now() >= snapshot_at
                {
                    spawn_snapshot(&snapshot_tx);
                    snapshot_at = Instant::now() + SNAPSHOT_EVERY;
                }
                if ready_due && matches!(conn, Conn::Up(_)) && app.bootstrap_progress == 100 {
                    ready_due = false;
                    // Proxy follows Tor, but only once Tor can carry traffic.
                    if let Err(error) = proxy::set_enabled(true) {
                        app.status = Some(error.to_string());
                    }
                    app.proxy_on = proxy::is_enabled().unwrap_or(app.proxy_on);
                    spawn_verify(&mut app, &verify_tx);
                }
                // Rotation is checked only while up: a NEWNYM has nowhere to go
                // while the control connection is down.
                if matches!(conn, Conn::Up(_))
                    && app.rotate_due(Instant::now())
                    && command(&mut app, &mut conn, "SIGNAL NEWNYM", "rotated the circuit").await
                {
                    spawn_verify(&mut app, &verify_tx);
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

/// Take a consensus snapshot on its own control connection. `ns/all` and the
/// country lookups take seconds, so they never run on the render loop.
fn spawn_snapshot(tx: &mpsc::Sender<Result<Snapshot, String>>) {
    let tx = tx.clone();
    tokio::spawn(async move {
        let result = control::snapshot(CONTROL_ADDR)
            .await
            .map_err(|error| format!("{error:#}"));
        let _ = tx.send(result).await;
    });
}

/// Read the exit config Tor already has, so the header's `want:` starts
/// truthful instead of assuming defaults. A restarted Tor also re-reads
/// torrc, so this runs on every (re)connect.
async fn read_exit_conf(app: &mut App, control: &mut Control) {
    match control.cmd("GETCONF ExitNodes").await {
        Ok(reply) => app.exit_country = parse_exit_conf(&reply.lines),
        Err(error) => app.status = Some(format!("GETCONF failed: {error}")),
    }
}

/// Show circuits that existed before we attached. Runs after the event
/// subscription is live, so a circuit seen by both paths just overwrites
/// itself in the map.
async fn seed_circuits(app: &mut App, control: &mut Control) {
    match control.cmd("GETINFO circuit-status").await {
        Ok(reply) => {
            for event in parse_circuit_status(&reply.lines) {
                app.apply(event);
            }
        }
        Err(error) => app.status = Some(format!("circuit-status failed: {error}")),
    }
}

/// Seed bootstrap progress and Tor's own verdict on its version. The
/// bootstrap events that fired before our subscription are gone, and a
/// restarted Tor may be a different build, so this runs on every (re)connect.
async fn read_status(app: &mut App, control: &mut Control) {
    match control
        .cmd("GETINFO status/bootstrap-phase status/version/current")
        .await
    {
        Ok(reply) => {
            if let Some(event) = parse_bootstrap_phase(&reply.lines) {
                app.apply(event);
            }
            app.version_warning = parse_version_warning(&reply.lines);
        }
        Err(error) => app.status = Some(format!("status query failed: {error}")),
    }
}

/// Resolve nickname and country for any fingerprint we have not seen.
///
/// A poisoned control connection must drop us into reconnect here too, not just
/// in `command` — otherwise a dead socket discovered during a geo lookup would
/// only ever surface as a status line.
async fn fill_relay_cache(app: &mut App, conn: &mut Conn) -> Result<(), String> {
    let Conn::Up(control) = conn else {
        return Ok(());
    };

    let mut failure = None;
    for fp in app.unknown_fingerprints() {
        // ponytail: blocks the render loop a few ms per new relay. Move to a
        // task if it visibly stutters.
        match control.relay_info(&fp).await {
            Ok(relay) => {
                app.relays.insert(fp, relay);
            }
            Err(error) => {
                let message = error.to_string();
                if message.contains("control connection closed") {
                    failure = Some(message);
                    break;
                }
                // A bridge is not in the consensus, so `ns/id` answers 552 for
                // it. Without a placeholder the loop would retry it on every
                // CIRC event and never reach the hops behind it.
                // ponytail: any other ns/id failure also sticks as "bridge"
                // until a restart; revisit if Tor grows a transient one.
                app.relays.insert(
                    fp,
                    Relay {
                        nick: "bridge".into(),
                        ip: String::new(),
                        country: "??".into(),
                    },
                );
            }
        }
    }

    let Some(message) = failure else {
        return Ok(());
    };
    if message.contains("control connection closed") {
        *conn = Conn::down_now();
        app.connected = false;
    }
    Err(format!("relay lookup failed: {message}"))
}

async fn handle_key(
    code: KeyCode,
    app: &mut App,
    conn: &mut Conn,
    daemon: &mut Option<Daemon>,
    country: &Option<String>,
    tor_bin: &Option<String>,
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
        KeyCode::Char('e') => app.open_picker(),
        KeyCode::Char('n') => {
            if command(app, conn, "SIGNAL NEWNYM", "new circuit requested").await {
                spawn_verify(app, verify_tx);
                // The user has the fresh circuit rotation would have given
                // them, so the timer starts over rather than firing seconds on.
                app.rotate_restart(Instant::now());
            }
        }
        KeyCode::Char('r') => {
            app.cycle_rotate(Instant::now());
            app.status = Some(match app.rotate_every {
                Some(every) => format!("auto-rotate every {} min", every.as_secs() / 60),
                None => "auto-rotate off".into(),
            });
        }
        KeyCode::Char('m') => app.show_map = !app.show_map,
        KeyCode::Char('p') if !proxy::SYSTEM => {
            app.status = Some(format!(
                "no system proxy on Linux; point apps at {}",
                proxy::SOCKS_URL
            ));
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
            None => {
                // Cloned so the arms below can still borrow `app` mutably.
                let bridges = app.bridges.clone();
                match tor_bin {
                    // Download prompts live pre-TUI only; a missing binary here
                    // means the user removed it since startup.
                    None => {
                        app.status = Some("no tor binary — restart oignon to download it".into())
                    }
                    Some(bin) => match daemon::start(bin, country.as_deref(), bridges.as_deref()) {
                        Ok(d) => {
                            *daemon = Some(d);
                            app.status = Some("starting tor…".into());
                            *conn = Conn::down_now();
                        }
                        Err(error) => app.status = Some(format!("starting tor: {error}")),
                    },
                }
            }
        },
        KeyCode::Char('?') => app.show_help = true,
        _ => {}
    }
}

async fn handle_picker_key(
    code: KeyCode,
    app: &mut App,
    conn: &mut Conn,
    verify_tx: &mpsc::Sender<Option<String>>,
) {
    let matches = filter_countries(&app.picker.query);
    match code {
        KeyCode::Esc => app.focus = Focus::Main,
        KeyCode::Down => {
            app.picker.selected = (app.picker.selected + 1).min(matches.len().saturating_sub(1))
        }
        KeyCode::Up => app.picker.selected = app.picker.selected.saturating_sub(1),
        KeyCode::Backspace => {
            app.picker.query.pop();
            app.picker.selected = 0;
        }
        KeyCode::Char(c) => {
            app.picker.query.push(c);
            app.picker.selected = 0;
        }
        KeyCode::Tab => {
            if let Some((code, _)) = matches.get(app.picker.selected)
                && !app.picker.marked.remove(*code)
            {
                app.picker.marked.insert((*code).to_string());
            }
        }
        KeyCode::Enter => {
            // Marks win; with none, the highlighted row is the choice.
            let chosen: Vec<String> = if app.picker.marked.is_empty() {
                matches
                    .get(app.picker.selected)
                    .map(|(code, _)| (*code).to_string())
                    .into_iter()
                    .collect()
            } else {
                app.picker.marked.iter().cloned().collect()
            };
            if chosen.is_empty() {
                return;
            }
            // The picker stays open on a refusal, so the user can mark a
            // country that actually has exits.
            let codes: Vec<&str> = chosen.iter().map(String::as_str).collect();
            if let Some(reason) = app.exit_refusal(&codes) {
                app.status = Some(reason);
                return;
            }
            let joined = chosen.join(",");
            // SETCONF alone leaves existing circuits on their old exit.
            // NEWNYM forces new streams onto new circuits.
            let set = format!(
                "SETCONF ExitNodes={}",
                chosen
                    .iter()
                    .map(|code| format!("{{{code}}}"))
                    .collect::<Vec<_>>()
                    .join(",")
            );
            let done = format!("exit set to {joined}");
            if command(app, conn, &set, &done).await
                && command(app, conn, "SIGNAL NEWNYM", &done).await
            {
                app.exit_country = Some(joined);
                spawn_verify(app, verify_tx);
                app.rotate_restart(Instant::now());
            }
            app.focus = Focus::Main;
        }
        _ => {}
    }
}

/// Issue a command. On failure, surface Tor's own error text and mark the
/// connection down. Returns whether it succeeded.
async fn command(app: &mut App, conn: &mut Conn, cmd: &str, success: &str) -> bool {
    let Conn::Up(control) = conn else {
        app.status = Some("not connected to Tor".into());
        return false;
    };
    match control.cmd(cmd).await {
        Ok(_) => {
            app.status = Some(success.to_string());
            true
        }
        Err(error) => {
            app.status = Some(format!("{cmd} failed: {error}"));
            // A closed socket surfaces here first. Drop to reconnect.
            if error.to_string().contains("control connection closed") {
                *conn = Conn::down_now();
                app.connected = false;
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fake_tor::FakeTor;

    #[test]
    fn cli_takes_a_transport_a_country_or_both() {
        let parse =
            |line: &[&str]| parse_args(&line.iter().map(|a| a.to_string()).collect::<Vec<_>>());

        assert_eq!(
            parse(&["--bridges", "obfs4"]),
            Ok((Some("obfs4".into()), None))
        );
        assert_eq!(
            parse(&["--bridges", "snowflake", "de"]),
            Ok((Some("snowflake".into()), Some("de".into())))
        );
        assert_eq!(parse(&["de"]), Ok((None, Some("de".into()))));
        assert_eq!(parse(&[]), Ok((None, None)));
        // A typo must not silently start Tor without bridges in a country
        // that censors it.
        assert!(parse(&["--bridges", "obfs5"]).is_err());
        assert!(parse(&["--bridges"]).is_err());
        assert!(parse(&["germany"]).is_err());
    }

    /// A bridge is not in the consensus, so Tor answers `552` for its
    /// fingerprint. Without a placeholder that failure stopped the loop, and
    /// every relay behind the bridge stayed unresolved — with bridges on, the
    /// guard is always a bridge, so the whole path would show as hex.
    #[tokio::test]
    async fn an_unknown_bridge_fingerprint_does_not_block_the_later_hops() {
        let bridge = "D9A82D2F9C2F65A18407B1D2B764F130847F8B5D";
        let fake = FakeTor::start_with(move |command| {
            let key = command.strip_prefix("GETINFO ")?;
            if key == format!("ns/id/{bridge}") {
                return Some(format!("552 Unrecognized key \"{key}\""));
            }
            let nick = match key {
                "ns/id/BBBB" => "middle",
                "ns/id/CCCC" => "exitrelay",
                "ip-to-country/185.220.101.1" => return Some(format!("250-{key}=de\n250 OK")),
                _ => return None,
            };
            Some(format!(
                "250+{key}=\nr {nick} lpXfw1/+uGEym58asExGOXAgzjE CBxUfIAvOU+C5iqjeK4K24NYVJs 2026-12-10 03:49:23 185.220.101.1 9001 0\n.\n250 OK"
            ))
        })
        .await;
        let (control, _events) = connect(&fake.addr).await.expect("fake Tor accepts us");
        let mut conn = Conn::Up(control);

        let mut app = App::default();
        app.apply(
            control::parse_event(&format!(
                "CIRC 1 BUILT ${bridge}~bridgeguard,$BBBB~middle,$CCCC~exitrelay"
            ))
            .expect("a real CIRC line"),
        );
        fill_relay_cache(&mut app, &mut conn)
            .await
            .expect("a 552 is not a lost connection");

        assert_eq!(app.relays[bridge].nick, "bridge");
        assert_eq!(app.relays[bridge].country, "??");
        assert_eq!(app.relays["CCCC"].nick, "exitrelay");
        assert_eq!(app.relays["CCCC"].country, "de");
        assert!(
            matches!(conn, Conn::Up(_)),
            "a 552 must not drop the connection"
        );
    }

    /// Bootstrap events that fired before our SETEVENTS never arrive, so a
    /// user attaching mid-bootstrap sees progress only if the connect path
    /// seeds it — and an out-of-date Tor must raise its warning there too.
    #[tokio::test]
    async fn connect_seeds_bootstrap_progress_and_version_warning() {
        let fake = FakeTor::start(&[(
            "GETINFO status/",
            concat!(
                r#"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=45 TAG=loading_descriptors SUMMARY="Loading relay descriptors""#,
                "\n250-status/version/current=obsolete\n250 OK",
            ),
        )])
        .await;
        let (mut control, _events) = connect(&fake.addr).await.expect("fake Tor accepts us");

        let mut app = App::default();
        read_status(&mut app, &mut control).await;

        assert_eq!(app.bootstrap_progress, 45);
        assert_eq!(app.bootstrap_summary, "Loading relay descriptors");
        assert_eq!(app.version_warning.as_deref(), Some("obsolete"));
        assert_eq!(app.status, None, "a good reply must raise no error");
    }

    /// Drive the picker the way a user does: through the real key handler,
    /// against a fake control port, starting from a freshly opened picker.
    async fn picker(fake: &FakeTor, keys: &[KeyCode]) -> App {
        picker_from(App::default(), fake, keys).await
    }

    /// The same, from state a snapshot has already reached.
    async fn picker_from(mut app: App, fake: &FakeTor, keys: &[KeyCode]) -> App {
        let (control, _events) = connect(&fake.addr).await.expect("fake Tor accepts us");
        let mut conn = Conn::Up(control);
        let (tx, _rx) = mpsc::channel(1);
        app.open_picker();
        for key in keys {
            handle_picker_key(*key, &mut app, &mut conn, &tx).await;
        }
        app
    }

    fn sets_exit_nodes(fake: &FakeTor) -> bool {
        fake.commands()
            .iter()
            .any(|c| c.starts_with("SETCONF ExitNodes"))
    }

    /// `ExitNodes` is a hard filter: applying a country the consensus has no
    /// exit in kills every exit circuit, so the pick must not reach Tor.
    #[tokio::test]
    async fn enter_refuses_a_country_with_no_known_exits() {
        let fake = FakeTor::start(&[]).await;
        let known = App {
            exit_counts: Some([("nl".to_string(), 12)].into_iter().collect()),
            ..App::default()
        };
        let app = picker_from(
            known,
            &fake,
            &keys(&[&typing("germany"), &[KeyCode::Enter]]),
        )
        .await;

        assert!(!sets_exit_nodes(&fake), "{:?}", fake.commands());
        assert_eq!(app.exit_country, None);
        assert!(
            app.status.as_deref().unwrap_or_default().contains("de"),
            "the status must name the dead country: {:?}",
            app.status
        );
    }

    /// Without a GeoIP database Tor matches no country code at all, so every
    /// country is dead, not just the empty ones.
    #[tokio::test]
    async fn enter_refuses_every_country_without_geoip() {
        let fake = FakeTor::start(&[
            (
                "GETINFO ns/all",
                concat!(
                    "250+ns/all=\n",
                    "r relay AAoQ1DAR6kkoo19hBAX5K0QztNw CBxUfIAvOU+C5iqjeK4K24NYVJs 2026-12-10 03:49:23 185.220.101.1 9001 0\n",
                    "s Exit Fast Running Stable Valid\n",
                    ".\n250 OK",
                ),
            ),
            ("GETINFO ip-to-country/", "551 GeoIP data not loaded"),
        ])
        .await;
        let snapshot = control::snapshot(&fake.addr).await.expect("ns/all answers");
        assert!(snapshot.no_geoip, "a 551 means Tor has no GeoIP data");

        let mut known = App::default();
        known.apply_snapshot(snapshot);
        let app = picker_from(
            known,
            &fake,
            &keys(&[&typing("germany"), &[KeyCode::Enter]]),
        )
        .await;

        assert!(!sets_exit_nodes(&fake), "{:?}", fake.commands());
        assert!(
            app.status.as_deref().unwrap_or_default().contains("GeoIP"),
            "the status must give the real reason: {:?}",
            app.status
        );
    }

    fn typing(text: &str) -> Vec<KeyCode> {
        text.chars().map(KeyCode::Char).collect()
    }

    fn keys(parts: &[&[KeyCode]]) -> Vec<KeyCode> {
        parts.concat()
    }

    /// Marking several countries must reach Tor as one ExitNodes list, and
    /// the marks must outlive retyping the filter — you cannot see Germany
    /// and the Netherlands at once.
    #[tokio::test]
    async fn marked_countries_apply_together() {
        let fake = FakeTor::start(&[]).await;
        let app = picker(
            &fake,
            &keys(&[
                &typing("germany"),
                &[KeyCode::Tab],
                &[KeyCode::Backspace; 7],
                &typing("netherlands"),
                &[KeyCode::Tab, KeyCode::Enter],
            ]),
        )
        .await;

        let log = fake.commands();
        let set = log
            .iter()
            .position(|c| c == "SETCONF ExitNodes={de},{nl}")
            .expect("both marks apply as one list");
        let newnym = log
            .iter()
            .position(|c| c == "SIGNAL NEWNYM")
            .expect("existing circuits keep the old exit without NEWNYM");
        assert!(set < newnym, "SETCONF must land before NEWNYM: {log:?}");
        assert_eq!(app.exit_country.as_deref(), Some("de,nl"));
        assert!(app.focus == Focus::Main, "applying closes the picker");
    }

    /// The one-country path stays: Enter with nothing marked applies the
    /// highlighted row.
    #[tokio::test]
    async fn enter_without_marks_applies_the_highlighted_country() {
        let fake = FakeTor::start(&[]).await;
        let app = picker(&fake, &keys(&[&typing("germany"), &[KeyCode::Enter]])).await;

        assert!(
            fake.commands()
                .contains(&"SETCONF ExitNodes={de}".to_string()),
            "{:?}",
            fake.commands()
        );
        assert_eq!(app.exit_country.as_deref(), Some("de"));
    }

    /// Reopening the picker must show what Tor is already set to, so Tab
    /// adds to that set instead of replacing it.
    #[tokio::test]
    async fn reopening_premarks_the_configured_countries() {
        let fake = FakeTor::start(&[]).await;
        let mut app = picker(&fake, &keys(&[&typing("germany"), &[KeyCode::Enter]])).await;
        app.open_picker();

        assert_eq!(
            app.picker.marked.iter().cloned().collect::<Vec<_>>(),
            vec!["de".to_string()]
        );
    }
}
