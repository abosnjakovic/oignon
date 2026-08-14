# Tor lifecycle takeover

Date: 2026-08-14
Status: approved

## Problem

rustor only attaches to a Tor that something else started. Starting and
stopping live in `tor-on`/`tor-off` fish functions: spawn `tor` as a
daemon, wait for the SOCKS port, flip the Wi-Fi proxy, verify the exit IP
via check.torproject.org, and `pkill` on the way down. The user wants
rustor to own all of that — the shell functions retire.

## Goals

1. rustor starts Tor when it is not running and stops it when rustor
   exits. Tor runs as a *child process*: quitting rustor takes Tor down.
2. A Tor found already running at launch is adopted **and owned** — quit
   kills it too. No stray daemons ever.
3. The Wi-Fi SOCKS proxy follows Tor: on once connected, off when Tor
   stops or rustor quits. A dead Tor behind an enabled proxy kills the
   network, so proxy-off on every stop path is mandatory.
4. `t` toggles Tor itself from inside the TUI (stop ↔ start). `p` still
   toggles the proxy alone.
5. The header shows the *verified* external IP fetched through Tor
   (check.torproject.org), refreshed after connect and after every exit
   change.
6. `rustor <cc>` starts with `ExitNodes {cc}`, replacing `tor-on <cc>`.

## Non-goals

- Bootstrap progress display (`STATUS_CLIENT` events). The reconnect
  loop's "connecting" state covers the gap.
- New dependencies. Process control shells out (`pgrep`, `kill`, `curl`)
  in the same style `proxy.rs` shells out to `networksetup`.
- Multiple network services (still Wi-Fi only).
- Deleting the fish functions (user's dotfiles; README marks them
  replaced).

## Design

### `daemon.rs` — Tor process ownership

```rust
pub enum Daemon {
    /// Child rustor spawned; handle reaps it.
    Spawned(tokio::process::Child),
    /// Pre-existing Tor adopted at launch; owned by pid.
    Adopted(u32),
}
```

- `find_running() -> Result<Option<u32>>` — `pgrep -x tor`, first pid of
  the output. No match (exit code 1) is `Ok(None)`, not an error.
- `start() -> Result<Daemon>` — spawn
  `tor -f ~/.config/tor/torrc [--ExitNodes {cc}]` with stdout/stderr
  null. No `--runasdaemon` — it must stay a child. Missing `tor` binary
  or torrc surfaces as an error.
- `Daemon::stop(self) -> Result<()>` — SIGTERM (`kill <pid>`), await
  exit up to 5 s (Spawned: `child.wait()`; Adopted: poll `pgrep` until
  gone), then SIGKILL fallback. Tor exits cleanly on SIGTERM.

### Startup flow (`main.rs`)

The current "no control port → print torrc lines and exit" gate is
replaced by:

1. `daemon::find_running()`. Running → adopt (`Daemon::Adopted`).
2. Not running → `daemon::start()` (with the CLI country if given).
   Failure to spawn (no `tor` binary, missing torrc) still prints and
   exits before the TUI, as today.
3. Enter the TUI immediately. The existing reconnect machinery
   (`Conn::Down` + backoff) polls the control port until Tor answers —
   no separate wait loop. Status line shows the reconnect message.
4. On first successful connect: proxy on (`proxy::set_enabled(true)`),
   then trigger a verify fetch.

### Stop paths

Every path that stops Tor runs the same sequence: proxy off, then
`Daemon::stop`.

- `q` / Esc: stop sequence, then quit as today (terminal restore in
  `main` is unchanged).
- `t` with Tor up: stop sequence; rustor stays open; `Daemon` becomes
  `None`, connection state goes `Down` but with retries suppressed
  (a stopped Tor must not trigger reconnect spam — the `Conn::Down`
  retry loop only runs while a daemon exists).
- `t` with Tor down: `daemon::start()`, reconnect loop attaches, proxy
  on at connect, verify fetch.

`App` gains no daemon knowledge; the `Daemon` lives beside `Conn` in the
main loop. The header's existing connected/DISCONNECTED text plus a
status message ("tor stopped — t starts it") covers the UI.

### Verified external IP

- `App.external_ip: Option<String>`, `App.verifying: bool`.
- Fetch = `curl -s --max-time 30 --socks5-hostname 127.0.0.1:9050
  https://check.torproject.org/api/ip` via `tokio::process`, spawned as
  a task; result delivered through an `mpsc` the main `select!` already
  polls (a new branch).
- Response body like `{"IsTor":true,"IP":"192.42.116.68"}`; extract the
  IP by substring (`"IP":"` … `"`), no serde. `IsTor:false` or curl
  failure → `external_ip = None` plus a status message.
- Triggers: first connect after any start, successful exit-country
  apply, `n` NEWNYM. Each trigger sets `verifying = true` and abandons
  the previous result.
- Header (after the exit relay): `ip: 192.42.116.68` verified, or
  `ip: verifying…` while a fetch runs, or nothing when unknown.

### CLI

`rustor [cc]` — optional 2-letter country code, validated
`^[a-zA-Z]{2}$` then lowercased. Applied only when rustor spawns Tor
(adopted Tor keeps its config; the picker can change it after attach).
Invalid code prints usage and exits. `std::env::args`, no clap.

### Error handling

- Spawn failure before the TUI: print and exit (as the port-check does
  today).
- `stop()` failure on quit: print after terminal restore — do not block
  exit.
- Proxy toggling failures: status line, as today.
- Verify failures: status line + no IP shown; never fatal.

## Testing

Unit (pure parsers and transitions):

- `parse_check_ip` extracts the IP from the check.torproject.org body;
  rejects `IsTor:false` and garbage.
- `parse_pgrep` first-pid extraction, empty output → `None`.
- Country-code validation: `de` ok, `DE` lowercased, `deu`/`d1` rejected.

Manual e2e (needs the real system): spawn/adopt/stop, proxy follows,
`t` toggle, quit kills Tor, verify IP appears and changes after `e`.

## Files touched

- Create: `src/daemon.rs`
- Modify: `src/main.rs` (startup, stop paths, `t` key, verify channel,
  CLI arg), `src/app.rs` (`external_ip`, `verifying`), `src/ui.rs`
  (header IP, help overlay entry, footer), `src/control.rs` (nothing
  expected), `README.md` (lifecycle rewrite; keys table).
