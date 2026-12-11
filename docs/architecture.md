# Architecture

Tor is the source of truth. oignon caches only what is expensive to re-fetch
(relay geo data and per-country exit counts) and derives everything else from
Tor's live event stream.

```
┌─ tokio select! loop (main.rs) ─────────────────────┐
│                                                    │
│  crossterm EventStream ──┐                         │
│  control event rx ───────┤                         │
│  verify result rx ───────┼──▶ App::apply ──▶ ui()  │
│  snapshot result rx ─────┤                         │
│  100ms tick ─────────────┘                         │
└────────────────────────────────────────────────────┘
         │                        ▲
         │ commands               │ 650 async events
         ▼                        │
   ┌──────────────────────────────────┐
   │ control.rs — TCP 127.0.0.1:9051  │
   └──────────────────────────────────┘
```

The tick reconnects with backoff, fires auto-rotate, and starts the first exit-IP
check and the relay snapshot once bootstrap reaches 100 %. Before that Tor has no
consensus and no circuits, so both would come back empty.

## Source layout

| File | Purpose | Depends on |
|---|---|---|
| `main.rs` | CLI, Tor startup/adoption, the `select!` loop, key handling, teardown | all |
| `control.rs` | Control protocol: connect, authenticate, command/reply, event stream, parsers, the relay snapshot | tokio |
| `daemon.rs` | Tor process ownership: find, spawn, stop; bundle install; bridge args from `pt_config.json`; external IP verification | tokio, serde_json |
| `app.rs` | Application state and the event-fold (`App::apply`) | control |
| `ui.rs` | Ratatui rendering, world map included — a pure function of `&App` | app, geo |
| `geo.rs` | Country centroids for the map, generated from Google's DSPL table | — |
| `proxy.rs` | System SOCKS proxy: `networksetup` on macOS; elsewhere env-only, with no system proxy | std::process |
| `fake_tor.rs` | Test only: a scripted control port the real client connects to | tokio |

Boundaries: `ui.rs` renders `&App` and returns nothing — it never issues
commands and holds no state. `app.rs` never touches the terminal. `control.rs`
knows nothing about either; it speaks the protocol and emits parsed events on
an mpsc channel. `daemon.rs` shells out (`pgrep`, `kill`, `curl`) in the same
style `proxy.rs` shells out to `networksetup`.

## Dependencies

`ratatui` + `crossterm` for the TUI, `tokio` because the control connection is
a long-lived socket carrying a push stream of events concurrently with
request/reply traffic — which is exactly what `select!` is for. `serde_json`
reads the Tor Expert Bundle's `pt_config.json` for built-in bridge lines.

There is no control-protocol crate dependency. `torut` is effectively
unmaintained, and the protocol is a line-based ASCII format that costs roughly
150 lines to parse. It is also the one place bugs genuinely live, so oignon
owns and tests it rather than vendoring an abandoned dependency.

## State model

`App` folds `TorEvent`s (`BW`, `CIRC`, `STREAM`, and `STATUS_CLIENT`
bootstrap notices) into bounded state: a 120-sample bandwidth ring, circuit
and stream maps keyed by id, and a relay cache keyed by fingerprint.

The relay snapshot runs on its own control connection, off the render loop.
One `GETINFO ns/all` gives every relay, and batched `ip-to-country` lookups
place them. It fills the relay cache up front and counts usable exits per
country (Exit flag, not BadExit). `exit_counts` stays `None` until a snapshot
lands, so the picker refuses a country only when the counts are known.

Three derivations matter:

- **`current_exit`** — the relay traffic actually leaves through: the newest
  *attached* stream's circuit (unattached streams carry `circ=0` and are
  skipped), falling back to the newest BUILT circuit. Only circuits user
  traffic can exit through count: `PURPOSE` GENERAL or any `CONFLUX_*`, and
  not built `IS_INTERNAL` or as a `ONEHOP_TUNNEL`. Internal and directory
  circuits end at arbitrary relays.
- **`exit_refusal`** — `ExitNodes` is a hard filter, so a set of countries
  with no running exit leaves no exit circuits at all. Enter refuses such a
  set, and refuses every country when Tor has no GeoIP data.
- **`on_reconnect`** — circuit and stream ids are meaningless across control
  connections and their CLOSED events were missed while down, so both maps
  are cleared on every reconnect, along with bootstrap progress and the
  version warning. The relay cache survives; fingerprints are global.

## Testing philosophy

Unit tests cover the parsers and state transitions — reply framing
(continuations, multiline blocks, dot-stuffing), event parsing, cookie-path
extraction, exit derivation, reconnect clearing, country validation, and the
check.torproject.org response.

Tests built on `fake_tor.rs` drive the real control client without a Tor:
handshake order, pushed events, hang-up, reconnect, relay lookups, picker
commands, snapshot batching, and bridge fingerprints missing from the
consensus. These run on Linux and macOS CI alike.

There is one render test, for the map's labels. Otherwise rendering has no
snapshot tests: it is a pure function of state whose failure mode is cosmetic,
while a parser's failure mode is showing the wrong exit country — the thing
this program exists to get right. Process spawn/stop paths are exercised by a
scripted tmux/vhs end-to-end pass (see the tapes in `vhs/`).
