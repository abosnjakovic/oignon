# rustor — design

A terminal UI for observing and controlling a running Tor daemon on macOS.

## Purpose

Replace the blunt `tor-on` / `tor-off` fish functions with a live view of what Tor
is doing, and make changing exit country cheap.

Today, `tor-on.fish` passes `--ExitNodes` as a launch flag, so changing exit
country means killing Tor and rebuilding every circuit from scratch. Tor's control
protocol can do it live. That control connection also carries a push stream of
bandwidth, circuit, and stream events — enough to justify a render loop rather
than a shell script.

## Success criteria

- Changing exit country takes effect without restarting Tor, and the reported
  public IP actually changes.
- Bandwidth, current circuit, and open streams update live without polling `pgrep`.
- Quitting rustor never stops Tor and never reverts a proxy change the user made.
  Exiting the UI is not an undo.
- A dropped control connection is visible on screen, never silent.

## Non-goals

- rustor does not supervise Tor's lifecycle. It attaches to a running daemon.
- No bridges, pluggable transports, relay benchmarking, or per-application proxying.
- No Tor implementation of our own. This is a client of `tor(1)`, not `arti`.

## Prerequisite: torrc

`~/stow/tor/.config/tor/torrc` gains two lines:

```
SOCKSPort 9050
ControlPort 9051
CookieAuthentication 1
```

This is additive. `tor-on.fish` and `tor-off.fish` continue to work unchanged.

`ControlPort` binds loopback only. Cookie authentication means no secret is
written into the stowed dotfiles repo — the cookie is 32 random bytes regenerated
in Tor's `DataDirectory` on each start. We never configure `HashedControlPassword`,
and we never bind the control port to a non-loopback address.

## Architecture

Tor is the source of truth. rustor caches only what is expensive to re-fetch
(relay geo data) and derives everything else from Tor's event stream.

```
┌─ tokio select! loop (main.rs) ─────────────────────┐
│                                                    │
│  crossterm EventStream ──┐                         │
│  control event rx ───────┼──▶ App::update ──▶ ui() │
│  100ms tick ─────────────┘                         │
└────────────────────────────────────────────────────┘
         │                        ▲
         │ commands               │ 650 async events
         ▼                        │
   ┌──────────────────────────────────┐
   │ control.rs — TCP 127.0.0.1:9051  │
   └──────────────────────────────────┘
```

Five source files:

| File | Purpose | Depends on |
|---|---|---|
| `main.rs` | Terminal setup, the `select!` loop, teardown | all |
| `control.rs` | Control protocol: connect, authenticate, command/reply, event stream | tokio |
| `app.rs` | Application state and the update function | control |
| `ui.rs` | Ratatui rendering. Pure function of `&App` | app |
| `proxy.rs` | `networksetup` wrapper | std::process |

`ui.rs` renders `&App` and returns nothing. It never issues commands and never
holds state. `app.rs` never touches the terminal. `control.rs` knows nothing about
either — it speaks the protocol and emits parsed events on an mpsc channel.

## Dependencies

- `ratatui` + `crossterm` — TUI and terminal events
- `tokio` — the control connection is a long-lived socket carrying a push stream
  of events concurrently with request/reply traffic; that is what `select!` is for

No control-protocol crate. `torut` exists but is effectively unmaintained, and the
protocol is a line-based ASCII format that costs roughly 150 lines to parse. It is
also the one place in this program where bugs will genuinely live, so we own it and
test it rather than vendoring an abandoned dependency. This is the only hand-rolled
component in the design.

## The control protocol

A reply is a sequence of lines sharing a status code:

- `250-key=value` — continuation line
- `250+key=` — begins a multiline block, terminated by a lone `.`
- `250 OK` — final line, ends the reply
- `650 ...` — an unsolicited asynchronous event, which may arrive at any time,
  including interleaved between a command being sent and its reply arriving

The parser must treat `650` lines as events regardless of where they appear in the
stream, and must not confuse a `.` terminating a multiline block with a `.` inside
one (Tor dot-stuffs; a literal leading `.` is sent as `..`).

### Connection sequence

1. `PROTOCOLINFO 1` → read `COOKIEFILE="/path/to/control_auth_cookie"`
2. Read those 32 bytes, hex-encode them
3. `AUTHENTICATE <hex>`
4. `SETEVENTS BW CIRC STREAM`

The cookie path is read from Tor rather than assumed. Guessing
`~/.tor/control_auth_cookie` works today and breaks the day `DataDirectory` is set.
One round trip buys correctness.

### Events consumed

| Event | Shape | Feeds |
|---|---|---|
| `BW` | `650 BW <read> <written>` — emitted once per second | bandwidth graph |
| `CIRC` | `650 CIRC <id> <status> <$fp~nick,...> PURPOSE=...` | circuit view |
| `STREAM` | `650 STREAM <id> <status> <circ_id> <target>` | stream table |

### Relay geo data

`CIRC` gives fingerprints, not locations. For each unseen fingerprint:

1. `GETINFO ns/id/<fp>` → the `r` line contains the relay's nickname and IP
2. `GETINFO ip-to-country/<ip>` → two-letter country code, from the GeoIP database
   Tor already ships

Cache by fingerprint. The same guard relay appears in every circuit, so this
settles quickly.

## Changing exit country

```
SETCONF ExitNodes={de}
SIGNAL NEWNYM
```

`SETCONF` alone changes configuration but does not move existing circuits — they
keep their old exit until they expire. `SIGNAL NEWNYM` forces new streams onto new
circuits. Omitting it produces the "I changed country and my IP didn't change" bug.

`StrictNodes` defaults to `0`: if the requested country has no usable exit, Tor
falls back to another country rather than failing. This matches the warning already
in `tor-on.fish`. A UI toggle sets `StrictNodes 1` for users who would rather fail
than leak through an unintended country.

### Country list

The control protocol has no query for "how many exit nodes are in Germany".
Obtaining real counts means either geo-locating every relay from `GETINFO ns/all`
(roughly 2000 sequential lookups) or an HTTP call to onionoo. Neither belongs in v1.

v1 ships a static ISO 3166-1 alpha-2 country list with no counts. Tor's silent
fallback covers the case where a chosen country has no exits. Exit counts fetched
from onionoo and cached to disk is the obvious follow-up, and is out of scope here.

## Views

| View | Source | Notes |
|---|---|---|
| Bandwidth | `BW` events | Sparkline of read/written bytes per second, fixed-size ring buffer |
| Circuit | `CIRC` events + geo cache | Guard, middle, exit — nickname and country per hop |
| Country picker | Static list | Searchable; applies `SETCONF` + `NEWNYM` |
| Streams | `STREAM` events | Target host mapped to its circuit |
| Proxy state | `networksetup -getsocksfirewallproxy Wi-Fi` | Read at startup and re-read after each toggle, not per tick — shelling out ten times a second would be wasteful |

## Network configuration

rustor toggles the macOS SOCKS proxy directly:

- read: `networksetup -getsocksfirewallproxy Wi-Fi`
- write: `networksetup -setsocksfirewallproxy Wi-Fi 127.0.0.1 9050`
  and `networksetup -setsocksfirewallproxystate Wi-Fi on|off`

The interface name `Wi-Fi` is hardcoded, matching `tor-on.fish`. This breaks on
Ethernet or tethering. Marked with a `ponytail:` comment naming the upgrade path —
enumerate services via `networksetup -listallnetworkservices`.

Any non-zero exit from `networksetup` surfaces its stderr in the UI. The proxy
state shown is always what was last read back from the system, never what rustor
believes it set.

## Lifecycle

rustor attaches; it does not own Tor.

- Tor already running → connect to the control port.
- Tor not running → offer to daemonise it (`tor -f ~/.config/tor/torrc
  --runasdaemon 1`), then connect. rustor still does not own it.
- rustor quits → Tor keeps running. The proxy is left in whatever state the user
  set it to. Nothing is reverted.

## Error handling

- Control connection drops → a disconnected banner is rendered, and rustor
  reconnects with exponential backoff. The UI never stalls silently on a dead socket.
- `AUTHENTICATE` fails → fatal, with the reason Tor gave. Almost always a missing
  `CookieAuthentication 1` or an unreadable cookie file, so say which.
- `SETCONF` rejected → Tor's error text is shown verbatim. The previous exit
  selection remains in effect, and the UI reflects that rather than the attempted one.
- `networksetup` fails → stderr shown, proxy state re-read rather than assumed.

Every one of these is visible on screen. Nothing is swallowed.

## Testing

Unit tests cover `control.rs` only:

- Reply framing: `250-` continuation, `250+` multiline block, dot-stuffing, `250 OK`
- A `650` event interleaved between a command and its reply
- Parsing each of `BW`, `CIRC`, `STREAM`
- `PROTOCOLINFO` cookie-path extraction, including a quoted path containing spaces

No TUI snapshot tests. The rendering is a pure function of state and its failure
mode is cosmetic; the parser's failure mode is showing the user the wrong exit
country, which is the thing this program exists to get right.
