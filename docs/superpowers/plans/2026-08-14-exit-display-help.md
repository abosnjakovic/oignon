# Exit Display and Help Overlay Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Header shows the exit relay actually carrying traffic (nick, country, IP), and `?` opens a keybind help overlay.

**Architecture:** Everything derives from state `App` already tracks — circuit/stream events and the relay cache. No new Tor control commands. One new derivation method on `App`, one new bool, two render changes.

**Tech Stack:** Rust, ratatui, crossterm, tokio. Existing crate, no new dependencies.

**Spec:** `docs/superpowers/specs/2026-08-14-exit-display-help-design.md`

## Global Constraints

- No new dependencies.
- No new Tor control commands — derive from existing `App` state only.
- Fingerprint truncation must be byte-safe: `fp.get(..8).unwrap_or(fp)`, never slicing (matches `render_circuits`).
- Run tests with `cargo test`; the binary needs a live Tor so manual checks are compile-only (`cargo build`) unless Tor is running.

---

### Task 1: `App::current_exit`

**Files:**
- Modify: `src/app.rs` (method on `impl App` after `unknown_fingerprints`, tests in existing `mod tests`)

**Interfaces:**
- Consumes: existing `App` fields `streams: BTreeMap<u32, StreamRow>`, `circuits: BTreeMap<u32, Circuit>`.
- Produces: `pub fn current_exit(&self) -> Option<&str>` — fingerprint of the current exit relay. Task 2 renders it.

- [ ] **Step 1: Write the failing tests**

Add to `mod tests` in `src/app.rs`:

```rust
/// The exit shown must be the one traffic uses: the newest stream's
/// circuit beats a newer circuit no stream is attached to.
#[test]
fn current_exit_prefers_stream_circuit_over_newer_idle_circuit() {
    let mut app = App::default();
    app.apply(TorEvent::Circ {
        id: 1,
        status: "BUILT".into(),
        path: vec![
            Hop { fp: "GUARD1".into(), nick: "g1".into() },
            Hop { fp: "EXIT1".into(), nick: "e1".into() },
        ],
    });
    app.apply(TorEvent::Circ {
        id: 2,
        status: "BUILT".into(),
        path: vec![
            Hop { fp: "GUARD2".into(), nick: "g2".into() },
            Hop { fp: "EXIT2".into(), nick: "e2".into() },
        ],
    });
    app.apply(TorEvent::Stream { id: 7, status: "SUCCEEDED".into(), circ: 1, target: "a.com:443".into() });
    assert_eq!(app.current_exit(), Some("EXIT1"));
}

#[test]
fn current_exit_falls_back_to_newest_built_circuit_without_streams() {
    let mut app = App::default();
    app.apply(TorEvent::Circ {
        id: 1,
        status: "BUILT".into(),
        path: vec![Hop { fp: "EXIT1".into(), nick: "e1".into() }],
    });
    app.apply(TorEvent::Circ {
        id: 2,
        status: "BUILT".into(),
        path: vec![Hop { fp: "EXIT2".into(), nick: "e2".into() }],
    });
    // EXTENDED circuits are not usable exits yet.
    app.apply(TorEvent::Circ {
        id: 3,
        status: "EXTENDED".into(),
        path: vec![Hop { fp: "EXIT3".into(), nick: "e3".into() }],
    });
    assert_eq!(app.current_exit(), Some("EXIT2"));
}

#[test]
fn current_exit_is_none_with_no_circuits() {
    assert_eq!(App::default().current_exit(), None);
}

/// A stream can reference a circuit rustor never saw (raced a CLOSED).
/// That must not hide a perfectly good BUILT circuit.
#[test]
fn current_exit_with_unknown_stream_circuit_falls_back_to_built() {
    let mut app = App::default();
    app.apply(TorEvent::Circ {
        id: 2,
        status: "BUILT".into(),
        path: vec![Hop { fp: "EXIT2".into(), nick: "e2".into() }],
    });
    app.apply(TorEvent::Stream { id: 7, status: "SUCCEEDED".into(), circ: 99, target: "a.com:443".into() });
    assert_eq!(app.current_exit(), Some("EXIT2"));
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test current_exit`
Expected: compile error — `current_exit` not found on `App`.

- [ ] **Step 3: Implement `current_exit`**

Add to `impl App` in `src/app.rs`, after `unknown_fingerprints`:

```rust
/// Fingerprint of the exit relay traffic currently uses.
///
/// Prefers the newest stream's circuit — that is where traffic actually
/// flows — and falls back to the newest BUILT circuit. `None` when
/// neither exists.
pub fn current_exit(&self) -> Option<&str> {
    let stream_circuit = self
        .streams
        .values()
        .next_back()
        .and_then(|s| self.circuits.get(&s.circ));
    let newest_built = self
        .circuits
        .values()
        .rev()
        .find(|c| c.status == "BUILT");
    stream_circuit
        .or(newest_built)
        .and_then(|c| c.path.last())
        .map(|hop| hop.fp.as_str())
}
```

(`BTreeMap` iterates in key order, so `.next_back()` is the highest stream id and `.rev().find(...)` is the highest-id BUILT circuit.)

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test`
Expected: all pass, including the 4 new tests.

- [ ] **Step 5: Commit**

```bash
git add src/app.rs
git commit -m "feat: derive current exit relay from stream and circuit state"
```

---

### Task 2: Header shows the actual exit

**Files:**
- Modify: `src/ui.rs:31-53` (`render_header`)

**Interfaces:**
- Consumes: `App::current_exit() -> Option<&str>` from Task 1; existing `app.relays: HashMap<String, Relay>` (`Relay { nick, ip, country }`).
- Produces: header line `tor connected  │  proxy on  │  exit: Nick [DE] 1.2.3.4  want: de strict`. Nothing downstream consumes this.

- [ ] **Step 1: Rewrite `render_header`**

Replace the body of `render_header` in `src/ui.rs`:

```rust
fn render_header(frame: &mut Frame, area: Rect, app: &App) {
    let (tor_text, tor_style) = if app.connected {
        ("tor connected", Style::default().fg(Color::Green))
    } else {
        ("DISCONNECTED — reconnecting", Style::default().fg(Color::Red).add_modifier(Modifier::BOLD))
    };
    let proxy = if app.proxy_on { "proxy on" } else { "proxy off" };

    // The relay traffic actually exits through — not the configured wish.
    let exit = match app.current_exit() {
        Some(fp) => match app.relays.get(fp) {
            Some(relay) => format!("{} [{}] {}", relay.nick, relay.country.to_uppercase(), relay.ip),
            None => format!("{}…", fp.get(..8).unwrap_or(fp)),
        },
        None => "none".into(),
    };
    let want = app.exit_country.as_deref().unwrap_or("any");
    let strict = if app.strict { " strict" } else { "" };

    let line = Line::from(vec![
        Span::styled(tor_text, tor_style),
        Span::raw("  │  "),
        Span::styled(proxy, if app.proxy_on { Style::default().fg(Color::Green) } else { Style::default().fg(Color::DarkGray) }),
        Span::raw("  │  exit: "),
        Span::styled(exit, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw("  want: "),
        Span::styled(want.to_string(), Style::default().add_modifier(Modifier::BOLD)),
        Span::styled(strict, Style::default().fg(Color::Yellow)),
    ]);
    frame.render_widget(
        Paragraph::new(line).block(Block::default().borders(Borders::ALL).title(" rustor ")),
        area,
    );
}
```

- [ ] **Step 2: Verify it compiles and existing tests pass**

Run: `cargo test`
Expected: compiles clean, all tests pass (render code has no unit tests in this codebase — that is the existing pattern).

- [ ] **Step 3: Commit**

```bash
git add src/ui.rs
git commit -m "feat: header shows the actual exit relay beside the configured country"
```

---

### Task 3: `?` help overlay

**Files:**
- Modify: `src/app.rs:36-52` (`App` struct — one field)
- Modify: `src/main.rs:159-192` (`handle_key`)
- Modify: `src/ui.rs` (`render`, `render_footer`, new `render_help`)
- Modify: `README.md` (keys table)

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `pub show_help: bool` on `App`; `?` opens the overlay, any key closes it.

- [ ] **Step 1: Add the field**

In `src/app.rs`, add to the `App` struct after `pub quit: bool,`:

```rust
pub show_help: bool,
```

- [ ] **Step 2: Key handling**

In `src/main.rs` `handle_key`, after the picker-focus early return and before the `match code`:

```rust
// Help swallows the next keypress — any key closes it, including `?`.
if app.show_help {
    app.show_help = false;
    return;
}
```

And add an arm to the `match code` block, after the `'p'` arm:

```rust
KeyCode::Char('?') => app.show_help = true,
```

- [ ] **Step 3: Render the overlay**

In `src/ui.rs`, add at the end of `render` (after the picker branch):

```rust
if app.show_help {
    render_help(frame, frame.area());
}
```

Add at the bottom of `src/ui.rs`:

```rust
/// Keybinds shown by the `?` overlay. Wording matches the README key table.
const HELP: &[(&str, &str)] = &[
    ("q / Esc", "quit (Tor keeps running)"),
    ("e", "choose exit country"),
    ("n", "new circuit (SIGNAL NEWNYM)"),
    ("p", "toggle the Wi-Fi SOCKS proxy"),
    ("s", "toggle StrictNodes"),
    ("?", "this help"),
];

fn render_help(frame: &mut Frame, area: Rect) {
    let height = HELP.len() as u16 + 2; // + borders
    let [_, middle, _] =
        Layout::vertical([Constraint::Fill(1), Constraint::Length(height), Constraint::Fill(1)]).areas(area);
    let [_, popup, _] =
        Layout::horizontal([Constraint::Percentage(25), Constraint::Percentage(50), Constraint::Percentage(25)]).areas(middle);

    frame.render_widget(Clear, popup);

    let lines: Vec<Line> = HELP
        .iter()
        .map(|(key, action)| {
            Line::from(vec![
                Span::styled(format!("{key:>7}  "), Style::default().fg(Color::Cyan)),
                Span::raw(*action),
            ])
        })
        .collect();
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(" keys ")),
        popup,
    );
}
```

- [ ] **Step 4: Footer hint**

In `render_footer` in `src/ui.rs`, change the fallback hint string to:

```rust
"q quit  e exit country  n new circuit  p toggle proxy  s strict  ? help",
```

- [ ] **Step 5: README keys table**

In `README.md`, add a row to the Keys table after the `s` row:

```markdown
| `?` | help overlay (any key closes) |
```

- [ ] **Step 6: Verify**

Run: `cargo test`
Expected: compiles clean, all tests pass.

If a Tor daemon is running (`tor-on` done): `cargo run`, press `?` — centered popup lists 6 keys; press any key — popup closes; header shows `exit: <nick> [CC] <ip>  want: any`.

- [ ] **Step 7: Commit**

```bash
git add src/app.rs src/main.rs src/ui.rs README.md
git commit -m "feat: ? help overlay and footer hint"
```
