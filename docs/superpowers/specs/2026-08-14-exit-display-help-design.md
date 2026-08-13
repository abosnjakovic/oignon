# Exit display and help overlay

Date: 2026-08-14
Status: approved

## Problem

The header shows only the *configured* exit country (`exit: de`), which is a
request, not a fact. The relay actually carrying traffic is invisible unless
the user reads the circuits pane and knows which circuit their streams use.
There is also no in-app list of keybinds; the footer hint line is the only
discovery mechanism.

## Goals

1. The header states the actual current exit relay: nickname, country, IP.
2. Switching exits stays the existing `n` (NEWNYM) — the display makes the
   switch verifiable, no new switching mechanism.
3. `?` opens a help overlay listing every keybind.

## Non-goals

- Picking a specific exit relay by fingerprint.
- Any new Tor control commands. Everything derives from state rustor already
  tracks (circuit events plus the relay cache).

## Design

### Current exit derivation

New method `App::current_exit(&self) -> Option<&str>` returning the exit
fingerprint:

1. Prefer the circuit that traffic actually uses: take the stream with the
   highest id, follow its `circ` id to a circuit, take that circuit's last
   hop.
2. Otherwise fall back to the BUILT circuit with the highest id (newest),
   last hop.
3. `None` when no candidate exists.

Rendering resolves the fingerprint through `app.relays`:

- Cache hit: `exit: NickName [DE] 1.2.3.4` — bold cyan nickname.
- Cache miss: `exit: A1B2C3D4…` — same byte-safe 8-char truncation the
  circuits pane uses.
- No circuit: `exit: none`.

The configured country remains visible as `want: de` (plus the existing
`strict` marker) next to the actual exit, so a requested-vs-actual mismatch
is obvious at a glance. When no country is configured, `want: any` as today.

### Help overlay

- New field `App.show_help: bool`.
- `?` in Main focus sets it; any key while shown closes it. Picker focus is
  unaffected (`?` there is typed into the query as today).
- Rendered as a centered popup over the main screen using the same
  `Clear`-then-layout pattern as the country picker. Contents: one line per
  key — `q`/Esc, `e`, `n`, `p`, `s`, `?` — with the same wording as the
  README key table.
- Footer hint line gains `? help`.

## Testing

Unit tests in `app.rs` on `current_exit`:

- Circuit with an attached stream wins over a newer idle BUILT circuit.
- With no streams, newest BUILT circuit wins.
- Empty state returns `None`.
- Stream pointing at an unknown circuit id falls back to newest BUILT.

Help overlay is a pure render branch plus a bool toggle; the toggle is
covered by the key-handling behavior, no dedicated test.

## Files touched

`src/app.rs`, `src/ui.rs`, `src/main.rs`. No new dependencies.
