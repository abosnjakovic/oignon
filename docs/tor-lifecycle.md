# Tor lifecycle

oignon owns Tor. It replaced the `tor-on`/`tor-off` shell functions: starting,
stopping, proxy management, and exit-IP verification all live in the TUI.

## Ownership model

At launch:

- **No `tor` binary anywhere** → oignon offers to download the official Tor
  Expert Bundle (version and per-OS sha256 pinned in `daemon.rs`) into
  `~/.local/share/oignon/` and uses that. On macOS it ad-hoc code-signs the
  binaries (Apple Silicon kills unsigned arm64 executables); on Linux it
  spawns them with `LD_LIBRARY_PATH` set to the bundle's own folder, which
  holds the `libevent` they link. A `tor` on PATH always wins over the
  bundled copy.
- **Tor not running** → oignon spawns `tor` as a *child process*, using
  `~/.config/tor/torrc` when it exists and sane default flags otherwise (see
  [configuration.md](configuration.md)) — never `--runasdaemon`, so quitting
  oignon takes Tor down.
  `kill_on_drop` backstops an oignon panic: no orphaned Tor, ever.
- **Tor already running under your user** → oignon adopts it by pid and owns
  it the same way. Quit kills it too. No stray daemons. `pgrep -x -u` scopes
  the search to your own processes, so a system-wide tor service — whose
  cookie oignon could not read and whose process it could not stop — is left
  alone and oignon starts its own.

The TUI opens immediately either way; the reconnect loop (exponential
backoff) performs the first connect once Tor's control port answers, so a
just-spawned Tor that is still bootstrapping simply shows "waiting for tor…".

## Stop paths

Every stop path runs the same sequence — **proxy off first, then Tor** — because
a dead Tor behind an enabled SOCKS proxy takes the whole network down:

- `q` / Esc — quit oignon: proxy off, SIGTERM Tor (5 s grace, then SIGKILL),
  terminal restored. Shutdown errors print after terminal restore.
- `t` — stop Tor but keep oignon open: proxy off, Tor stopped, reconnect
  retries suppressed (no spam against a deliberately stopped daemon). `t`
  again starts a fresh child and the loop reattaches.

## Proxy follows Tor, on macOS

On macOS the Wi-Fi SOCKS proxy is switched on
(`networksetup -setsocksfirewallproxy Wi-Fi 127.0.0.1 9050`) only once Tor
finishes bootstrapping after each control-port connect. The control port
answers long before Tor can carry traffic, so connecting to a Tor that is
still bootstrapping switches the proxy off, even when a killed oignon left it
on. Until the header reads "tor connected", apps connect directly, not
through Tor. If Tor dies, the proxy stays on and traffic fails until a Tor
answers again. On every stop path it is switched off. The `p` key still
toggles the proxy independently, and the state shown is always re-read from
the system, never assumed.

The network service name `Wi-Fi` is hardcoded; Ethernet and tethering are not
handled yet.

Elsewhere there is no system proxy: `proxy::is_enabled` is always false and
`set_enabled` does nothing, the header shows `socks5h://127.0.0.1:9050`, and
the stop paths carry on unchanged.

## Verified exit IP

The header's `ip:` field is not inferred from the consensus — it is fetched
*through Tor* from `https://check.torproject.org/api/ip` (via
`curl --socks5-hostname`). A response with `IsTor:false` is discarded: showing
that IP would falsely imply traffic is torified.

Verification re-runs after every connect, every `n` (NEWNYM), and every exit
country change. The fetch rides a fresh stream, which Tor routes over the new
circuits — so the verified IP is exactly what the outside world sees. The
consensus IP of the exit relay and the verified egress IP can legitimately
differ (multi-homed exits); that is why both are shown.

## CLI

```
oi              # start/adopt Tor, exits wherever
oi de           # spawn Tor with --ExitNodes {de}
```

(The package is `oignon`; the installed binary is the shorthand `oi`.)

The country argument applies only when oignon spawns Tor; an adopted Tor
keeps its configuration (change it live with `e`). Invalid codes exit with a
usage line and status 2.
