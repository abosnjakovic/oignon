# Architecture

Tor is the source of truth. oignon caches only what is expensive to re-fetch
(relay geo data) and derives everything else from Tor's live event stream.

```
┌─ tokio select! loop (main.rs) ─────────────────────┐
│                                                    │
│  crossterm EventStream ──┐                         │
│  control event rx ───────┤                         │
│  verify result rx ───────┼──▶ App::apply ──▶ ui()  │
│  100ms tick ─────────────┘                         │
└────────────────────────────────────────────────────┘
         │                        ▲
         │ commands               │ 650 async events
         ▼                        │
   ┌──────────────────────────────────┐
   │ control.rs — TCP 127.0.0.1:9051  │
   └──────────────────────────────────┘
```

## Source layout

| File | Purpose | Depends on |
|---|---|---|
| `main.rs` | CLI, Tor startup/adoption, the `select!` loop, key handling, teardown | all |
| `control.rs` | Control protocol: connect, authenticate, command/reply, event stream, parsers | tokio |
| `daemon.rs` | Tor process ownership: find, spawn, stop; external IP verification | tokio |
| `app.rs` | Application state and the event-fold (`App::apply`) | control |
| `ui.rs` | Ratatui rendering — a pure function of `&App` | app |
| `proxy.rs` | macOS `networksetup` wrapper for the Wi-Fi SOCKS proxy | std::process |

Boundaries: `ui.rs` renders `&App` and returns nothing — it never issues
commands and holds no state. `app.rs` never touches the terminal. `control.rs`
knows nothing about either; it speaks the protocol and emits parsed events on
an mpsc channel. `daemon.rs` shells out (`pgrep`, `kill`, `curl`) in the same
style `proxy.rs` shells out to `networksetup`.

## Dependencies

`ratatui` + `crossterm` for the TUI, `tokio` because the control connection is
a long-lived socket carrying a push stream of events concurrently with
request/reply traffic — which is exactly what `select!` is for.

There is no control-protocol crate dependency. `torut` is effectively
unmaintained, and the protocol is a line-based ASCII format that costs roughly
150 lines to parse. It is also the one place bugs genuinely live, so oignon
owns and tests it rather than vendoring an abandoned dependency.

## State model

`App` folds `TorEvent`s (`BW`, `CIRC`, `STREAM`) into bounded state: a
120-sample bandwidth ring, circuit and stream maps keyed by id, and a relay
cache keyed by fingerprint. Two derivations matter:

- **`current_exit`** — the relay traffic actually leaves through: the newest
  *attached* stream's circuit (unattached streams carry `circ=0` and are
  skipped), falling back to the newest BUILT circuit.
- **`on_reconnect`** — circuit and stream ids are meaningless across control
  connections and their CLOSED events were missed while down, so both maps
  are cleared on every reconnect. The relay cache survives; fingerprints are
  global.

## Testing philosophy

Unit tests cover the parsers and state transitions — reply framing
(continuations, multiline blocks, dot-stuffing), event parsing, cookie-path
extraction, exit derivation, reconnect clearing, country validation, and the
check.torproject.org response. There are no TUI snapshot tests: rendering is a
pure function of state whose failure mode is cosmetic, while a parser's
failure mode is showing the wrong exit country — the thing this program
exists to get right. Process spawn/stop paths are exercised by a scripted
tmux/vhs end-to-end pass (see the tapes in `vhs/`).
