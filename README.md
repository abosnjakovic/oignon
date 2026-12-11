# oignon

Use Tor like a VPN with a country of your choice as the exit — from a
terminal, on macOS and Linux.

Strictly, Tor is not a VPN: your traffic hops through three onion relays run
by strangers instead of one tunnel run by a company you pay. Slower, but no
single operator sees both you and your destination. oignon makes that feel
like a VPN anyway: one command runs Tor, `e` picks the exit country live,
and the header shows your verified exit IP. On macOS it also flips the Wi-Fi
SOCKS proxy on, so the whole machine goes through Tor; on Linux it leaves
your system settings alone and shows the SOCKS address to point apps at.
Quitting cleans up — Tor stopped, and the macOS proxy off.


![live dashboard: bandwidth, circuits, streams, verified exit IP](docs/vhs/dashboard.gif)

## Requirements

None. No `tor` on PATH? oignon offers to download the official
[Tor Expert Bundle](https://www.torproject.org/download/tor/) (pinned
version, checksum-verified; macOS arm64 and x86_64, Linux x86_64) into
`~/.local/share/oignon/` — the bundle also
ships the GeoIP data, so relay countries just work. No torrc needed either —
without one, oignon starts Tor with sane defaults:

    SOCKSPort 9050
    ControlPort 9051
    CookieAuthentication 1

If `~/.config/tor/torrc` exists it is used instead; it must expose the same
control port. For relay countries you also want Tor's GeoIP databases — some
packagings ship them, Nix's does not. Setup details:
[docs/configuration.md](docs/configuration.md).

## Install

    brew tap abosnjakovic/oignon https://github.com/abosnjakovic/oignon
    brew install oignon

or

    cargo install oignon

## Run

    oi                  # starts Tor if needed, adopts it if running
    oi de               # same, requesting exits in Germany
    oi --bridges obfs4  # reach Tor through the bundle's obfs4 bridges

(the installed command is `oi`; use `cargo run` / `cargo run de` from a checkout)

Quitting oignon stops Tor and, on macOS, disables the Wi-Fi SOCKS proxy. On
Linux nothing system-wide changes: point applications at
`socks5h://127.0.0.1:9050`. A Tor found already running under your user at
launch is adopted and owned — quit stops it too.

## Keys

| Key | Action |
|-----|--------|
| `q` / Esc | quit (stops Tor, proxy off) |
| `e` | choose exit countries |
| Tab | in the picker: mark a country |
| `n` | new circuit (`SIGNAL NEWNYM`) |
| `r` | auto-rotate the circuit: off / 1m / 5m / 10m |
| `m` | show the circuit on a world map |
| `p` | toggle the Wi-Fi SOCKS proxy (macOS; on Linux it shows the SOCKS address) |
| `s` | toggle `StrictNodes` |
| `t` | start / stop Tor |
| `?` | help overlay (any key closes) |

In the country picker: type to filter, Up/Down to move, Tab to mark a country.
Each row shows how many running exits that country has. Enter applies the
marks, or the highlighted country when none are marked; Esc cancels.

![choosing a German exit, then re-verifying the IP](docs/vhs/picker.gif)

![the ? help overlay](docs/vhs/help.gif)

## Notes

The header's `exit:` is the relay your traffic actually leaves through,
derived from live circuit and stream events; `want:` is what you asked for;
`ip:` is the exit IP verified through Tor itself via check.torproject.org.

`ExitNodes` is a hard filter: Tor never falls back to another country. A
country with no running exit gets no exit circuits at all, and traffic stops
rather than leaving somewhere else. So the picker counts the exits in each
country, dims the empty ones and refuses to apply them — the counts come
from a consensus snapshot taken at connect and refreshed hourly. They are
approximate, because exit policies vary by port.

`r` cycles the auto-rotate interval, and the header shows it as `rotate 5m`.
Each rotation is a `SIGNAL NEWNYM`, which only sends *new* streams down fresh
circuits: connections already open — a download, an SSH session — stay on
their old circuit and exit until they end. A manual `n` or an exit change
restarts the countdown, and nothing rotates while Tor is disconnected.

`oi --bridges obfs4` (or `snowflake`) reaches Tor through bridges instead of
a public guard, for networks that block Tor. The bridge lines ship with the
Tor Expert Bundle, so oignon offers to download it even when a `tor` is
already on PATH, and the header shows `bridges: obfs4`. Bridges are chosen
when Tor starts, so they need a Tor oignon starts itself — with one already
running, stop it first. The first hop is a bridge, which is not in the
consensus, so it shows as `bridge [??]`. Details:
[docs/configuration.md](docs/configuration.md).

## Documentation

| Page | Covers |
|---|---|
| [Architecture](docs/architecture.md) | Module layout, data flow, state model, testing philosophy |
| [Tor lifecycle](docs/tor-lifecycle.md) | Process ownership, stop paths, proxy follow, verified exit IP, CLI |
| [Control protocol](docs/control-protocol.md) | Reply framing, handshake, events, geo lookups, exit switching |
| [Configuration](docs/configuration.md) | torrc, GeoIP setup, bridges, proxy per platform, demo recordings |
