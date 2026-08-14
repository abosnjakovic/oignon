mod app;
mod control;
mod daemon;
mod proxy;
mod ui;

use anyhow::Result;
use app::{filter_countries, App, Focus};
use control::{connect, parse_exit_conf, Control, TorEvent, CONTROL_ADDR};
use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind};
use futures::StreamExt;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{interval, Instant};

const MAX_BACKOFF: Duration = Duration::from_secs(30);

enum Conn {
    Up(Control),
    Down { retry_at: Instant, backoff: Duration },
}

impl Conn {
    fn down_now() -> Self {
        Conn::Down { retry_at: Instant::now(), backoff: Duration::from_millis(500) }
    }

    /// Back off, doubling up to MAX_BACKOFF.
    fn backed_off(backoff: Duration) -> Self {
        let next = (backoff * 2).min(MAX_BACKOFF);
        Conn::Down { retry_at: Instant::now() + backoff, backoff: next }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Fail loudly, before taking over the terminal, if Tor is not listening.
    if tokio::net::TcpStream::connect(CONTROL_ADDR).await.is_err() {
        eprintln!("No Tor control port at {CONTROL_ADDR}.");
        eprintln!("Start Tor with `tor-on`, and ensure torrc has:");
        eprintln!("    ControlPort 9051");
        eprintln!("    CookieAuthentication 1");
        std::process::exit(1);
    }

    let mut terminal = ratatui::init();
    let result = run(&mut terminal).await;
    ratatui::restore();
    result
}

async fn run(terminal: &mut ratatui::DefaultTerminal) -> Result<()> {
    let mut app = App {
        proxy_on: proxy::is_enabled().unwrap_or(false),
        ..Default::default()
    };

    let (mut conn, mut events) = match connect(CONTROL_ADDR).await {
        Ok((mut control, events)) => {
            app.connected = true;
            read_exit_conf(&mut app, &mut control).await;
            (Conn::Up(control), events)
        }
        Err(error) => {
            app.status = Some(error.to_string());
            (Conn::down_now(), mpsc::channel(1).1)
        }
    };

    let mut keys = EventStream::new();
    let mut tick = interval(Duration::from_millis(100));

    while !app.quit {
        terminal.draw(|frame| ui::render(frame, &app))?;

        tokio::select! {
            Some(Ok(event)) = keys.next() => {
                if let Event::Key(key) = event
                    && key.kind == KeyEventKind::Press {
                        handle_key(key.code, &mut app, &mut conn).await;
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
            _ = tick.tick() => {
                if let Conn::Down { retry_at, backoff } = conn {
                    app.connected = false;
                    if Instant::now() >= retry_at {
                        match connect(CONTROL_ADDR).await {
                            Ok((mut control, new_events)) => {
                                app.on_reconnect();
                                app.connected = true;
                                app.status = None;
                                read_exit_conf(&mut app, &mut control).await;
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
    Ok(())
}

/// Read the exit config Tor already has, so the header's `want:` starts
/// truthful instead of assuming defaults. A restarted Tor also re-reads
/// torrc, so this runs on every (re)connect.
async fn read_exit_conf(app: &mut App, control: &mut Control) {
    match control.cmd("GETCONF ExitNodes StrictNodes").await {
        Ok(reply) => (app.exit_country, app.strict) = parse_exit_conf(&reply.lines),
        Err(error) => app.status = Some(format!("GETCONF failed: {error}")),
    }
}

/// Resolve nickname and country for any fingerprint we have not seen.
///
/// A poisoned control connection must drop us into reconnect here too, not just
/// in `command` — otherwise a dead socket discovered during a geo lookup would
/// only ever surface as a status line.
async fn fill_relay_cache(app: &mut App, conn: &mut Conn) -> Result<(), String> {
    let Conn::Up(control) = conn else { return Ok(()) };

    let mut failure = None;
    for fp in app.unknown_fingerprints() {
        // ponytail: blocks the render loop a few ms per new relay. Move to a
        // task if it visibly stutters.
        match control.relay_info(&fp).await {
            Ok(relay) => {
                app.relays.insert(fp, relay);
            }
            Err(error) => {
                failure = Some(error.to_string());
                break;
            }
        }
    }

    let Some(message) = failure else { return Ok(()) };
    if message.contains("control connection closed") {
        *conn = Conn::down_now();
        app.connected = false;
    }
    Err(format!("relay lookup failed: {message}"))
}

async fn handle_key(code: KeyCode, app: &mut App, conn: &mut Conn) {
    if app.focus == Focus::Picker {
        handle_picker_key(code, app, conn).await;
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
            command(app, conn, "SIGNAL NEWNYM", "new circuit requested").await;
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
        KeyCode::Char('?') => app.show_help = true,
        _ => {}
    }
}

async fn handle_picker_key(code: KeyCode, app: &mut App, conn: &mut Conn) {
    let matches = filter_countries(&app.picker.query);
    match code {
        KeyCode::Esc => app.focus = Focus::Main,
        KeyCode::Down => app.picker.selected = (app.picker.selected + 1).min(matches.len().saturating_sub(1)),
        KeyCode::Up => app.picker.selected = app.picker.selected.saturating_sub(1),
        KeyCode::Backspace => {
            app.picker.query.pop();
            app.picker.selected = 0;
        }
        KeyCode::Char(c) => {
            app.picker.query.push(c);
            app.picker.selected = 0;
        }
        KeyCode::Enter => {
            let Some((code, name)) = matches.get(app.picker.selected).copied() else { return };
            // SETCONF alone leaves existing circuits on their old exit.
            // NEWNYM forces new streams onto new circuits.
            let set = format!("SETCONF ExitNodes={{{code}}}");
            if command(app, conn, &set, &format!("exit set to {name}")).await {
                command(app, conn, "SIGNAL NEWNYM", &format!("exit set to {name}")).await;
                app.exit_country = Some(code.to_string());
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
