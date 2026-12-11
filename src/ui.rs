use crate::app::{App, Focus, filter_countries};
use crate::geo;
use crate::proxy;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::Marker;
use ratatui::text::{Line, Span};
use ratatui::widgets::canvas::{Canvas, Line as MapLine, Map, MapResolution};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Row, Sparkline, Table};

pub fn render(frame: &mut Frame, app: &App) {
    let [header, graph, panes, footer] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(9),
        Constraint::Min(6),
        Constraint::Length(1),
    ])
    .areas(frame.area());

    render_header(frame, header, app);
    render_bandwidth(frame, graph, app);

    let [circuits, streams] =
        Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)]).areas(panes);
    if app.show_map {
        render_map(frame, circuits, app);
    } else {
        render_circuits(frame, circuits, app);
    }
    render_streams(frame, streams, app);
    render_footer(frame, footer, app);

    if app.focus == Focus::Picker {
        render_picker(frame, frame.area(), app);
    }

    if app.show_help {
        render_help(frame, frame.area());
    }
}

fn render_header(frame: &mut Frame, area: Rect, app: &App) {
    // Bootstrap replaces "tor connected": the control port answers long
    // before Tor can carry traffic, so claiming a connection is a lie.
    let (tor_text, tor_style) = if !app.connected {
        (
            "DISCONNECTED — reconnecting".to_string(),
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        )
    } else if app.bootstrap_progress < 100 {
        let summary = match app.bootstrap_summary.as_str() {
            "" => String::new(),
            s => format!(" · {s}"),
        };
        (
            format!("bootstrapping {}%{summary}", app.bootstrap_progress),
            Style::default().fg(Color::Yellow),
        )
    } else {
        (
            "tor connected".to_string(),
            Style::default().fg(Color::Green),
        )
    };
    // Without a system proxy there is no state to show, so the header shows
    // the address the user must point apps at instead.
    let proxy = if !proxy::SYSTEM {
        proxy::SOCKS_URL
    } else if app.proxy_on {
        "proxy on"
    } else {
        "proxy off"
    };

    // The relay traffic actually exits through — not the configured wish.
    let exit = match app.current_exit() {
        Some(fp) => match app.relays.get(fp) {
            Some(relay) => format!(
                "{} [{}] {}",
                relay.nick,
                relay.country.to_uppercase(),
                relay.ip
            ),
            None => format!("{}…", fp.get(..8).unwrap_or(fp)),
        },
        None => "none".into(),
    };
    let want = app.exit_country.as_deref().unwrap_or("any");
    let strict = if app.strict { " strict" } else { "" };

    let mut spans = vec![
        Span::styled(tor_text, tor_style),
        Span::raw("  │  "),
        Span::styled(
            proxy,
            if app.proxy_on {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::DarkGray)
            },
        ),
        Span::raw("  │  exit: "),
        Span::styled(
            exit,
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  want: "),
        Span::styled(
            want.to_string(),
            Style::default().add_modifier(Modifier::BOLD),
        ),
        Span::styled(strict, Style::default().fg(Color::Yellow)),
    ];
    if app.verifying {
        spans.push(Span::raw("  ip: "));
        spans.push(Span::styled(
            "verifying…",
            Style::default().fg(Color::DarkGray),
        ));
    } else if let Some(ip) = &app.external_ip {
        spans.push(Span::raw("  ip: "));
        spans.push(Span::styled(ip.clone(), Style::default().fg(Color::Green)));
    }
    // Silent until the snapshot lands: unknown counts are not zero counts.
    if let Some(warning) = app.no_exit_warning() {
        spans.push(Span::raw("  │  "));
        spans.push(Span::styled(warning, Style::default().fg(Color::Yellow)));
    }
    if let Some(status) = &app.version_warning {
        spans.push(Span::raw("  │  "));
        spans.push(Span::styled(
            format!("tor {status}"),
            Style::default().fg(Color::Yellow),
        ));
    }
    if let Some(every) = app.rotate_every {
        spans.push(Span::raw("  │  "));
        spans.push(Span::styled(
            format!("rotate {}m", every.as_secs() / 60),
            Style::default().fg(Color::DarkGray),
        ));
    }
    if let Some(transport) = &app.bridges {
        spans.push(Span::raw("  │  "));
        spans.push(Span::styled(
            format!("bridges: {transport}"),
            Style::default().fg(Color::DarkGray),
        ));
    }
    let line = Line::from(spans);
    frame.render_widget(
        Paragraph::new(line).block(Block::default().borders(Borders::ALL).title(" oignon ")),
        area,
    );
}

fn render_bandwidth(frame: &mut Frame, area: Rect, app: &App) {
    let [down, up] =
        Layout::vertical([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)]).areas(area);

    let read: Vec<u64> = app.bw.iter().map(|(r, _)| *r).collect();
    let written: Vec<u64> = app.bw.iter().map(|(_, w)| *w).collect();
    let last_read = read.last().copied().unwrap_or(0);
    let last_written = written.last().copied().unwrap_or(0);

    frame.render_widget(
        Sparkline::default()
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" down {} ", human_rate(last_read))),
            )
            .data(read)
            .style(Style::default().fg(Color::Cyan)),
        down,
    );
    frame.render_widget(
        Sparkline::default()
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(format!(" up {} ", human_rate(last_written))),
            )
            .data(written)
            .style(Style::default().fg(Color::Magenta)),
        up,
    );
}

fn human_rate(bytes_per_sec: u64) -> String {
    match bytes_per_sec {
        b if b >= 1 << 20 => format!("{:.1} MB/s", b as f64 / (1 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.1} KB/s", b as f64 / (1 << 10) as f64),
        b => format!("{b} B/s"),
    }
}

fn render_circuits(frame: &mut Frame, area: Rect, app: &App) {
    let items: Vec<ListItem> = app
        .circuits
        .iter()
        .map(|(id, circuit)| {
            let hops: Vec<String> = circuit
                .path
                .iter()
                .map(|hop| match app.relays.get(&hop.fp) {
                    Some(relay) => format!("{} [{}]", relay.nick, relay.country.to_uppercase()),
                    // `get`, not indexing: a fingerprint should be 40-char hex,
                    // but nothing enforces that, so avoid the framer's old panic.
                    None => format!("{}…", hop.fp.get(..8).unwrap_or(&hop.fp)),
                })
                .collect();
            ListItem::new(format!(
                "{id:>4} {:<8} {}",
                circuit.status,
                hops.join(" → ")
            ))
        })
        .collect();

    frame.render_widget(
        List::new(items).block(Block::default().borders(Borders::ALL).title(" circuits ")),
        area,
    );
}

/// The current circuit's hops on a world map, at country centroids.
fn render_map(frame: &mut Frame, area: Rect, app: &App) {
    let Some(circuit) = app.current_circuit() else {
        frame.render_widget(
            Paragraph::new("no circuit yet — Tor builds one as soon as traffic flows")
                .block(Block::default().borders(Borders::ALL).title(" map ")),
            area,
        );
        return;
    };

    let codes = circuit
        .path
        .iter()
        .map(|hop| match app.relays.get(&hop.fp) {
            Some(relay) => relay.country.to_uppercase(),
            None => "??".to_string(),
        });
    // A hop Tor could not place — "??", or a code the centroid table lacks —
    // has nowhere to go on the canvas, so name it in the title instead.
    let (placed, unplaced): (Vec<_>, Vec<_>) =
        codes.partition(|code| geo::centroid(code).is_some());
    let placed: Vec<(String, (f64, f64))> = placed
        .into_iter()
        .map(|code| {
            let point = geo::centroid(&code).expect("partitioned on having a centroid");
            (code, point)
        })
        .collect();

    let title = if unplaced.is_empty() {
        " map ".to_string()
    } else {
        format!(" map — not placed: {} ", unplaced.join(", "))
    };

    frame.render_widget(
        Canvas::default()
            .block(Block::default().borders(Borders::ALL).title(title))
            .marker(Marker::Braille)
            .x_bounds([-180.0, 180.0])
            .y_bounds([-90.0, 90.0])
            .paint(|ctx| {
                ctx.draw(&Map {
                    resolution: MapResolution::High,
                    color: Color::DarkGray,
                });
                ctx.layer();
                for pair in placed.windows(2) {
                    ctx.draw(&MapLine {
                        x1: pair[0].1.1,
                        y1: pair[0].1.0,
                        x2: pair[1].1.1,
                        y2: pair[1].1.0,
                        color: Color::Yellow,
                    });
                }
                for (index, (code, (lat, lon))) in placed.iter().enumerate() {
                    let colour = if index + 1 == placed.len() {
                        Color::LightGreen
                    } else {
                        Color::LightCyan
                    };
                    ctx.print(
                        *lon,
                        *lat,
                        Span::styled(code.clone(), Style::default().fg(colour)),
                    );
                }
            }),
        area,
    );
}

fn render_streams(frame: &mut Frame, area: Rect, app: &App) {
    let rows: Vec<Row> = app
        .streams
        .iter()
        .map(|(id, s)| {
            Row::new(vec![
                id.to_string(),
                s.circ.to_string(),
                s.status.clone(),
                s.target.clone(),
            ])
        })
        .collect();

    let widths = [
        Constraint::Length(5),
        Constraint::Length(5),
        Constraint::Length(11),
        Constraint::Min(10),
    ];
    frame.render_widget(
        Table::new(rows, widths)
            .header(
                Row::new(vec!["id", "circ", "status", "target"])
                    .style(Style::default().add_modifier(Modifier::BOLD)),
            )
            .block(Block::default().borders(Borders::ALL).title(" streams ")),
        area,
    );
}

fn render_footer(frame: &mut Frame, area: Rect, app: &App) {
    let text = match &app.status {
        Some(message) => Span::styled(message.clone(), Style::default().fg(Color::Yellow)),
        None => Span::styled(
            "q quit  e exit country  n new circuit  r rotate  m map  p toggle proxy  s strict  t tor  ? help",
            Style::default().fg(Color::DarkGray),
        ),
    };
    frame.render_widget(Paragraph::new(Line::from(text)), area);
}

fn render_picker(frame: &mut Frame, area: Rect, app: &App) {
    let [_, middle, _] = Layout::vertical([
        Constraint::Percentage(15),
        Constraint::Percentage(70),
        Constraint::Percentage(15),
    ])
    .areas(area);
    let [_, popup, _] = Layout::horizontal([
        Constraint::Percentage(30),
        Constraint::Percentage(40),
        Constraint::Percentage(30),
    ])
    .areas(middle);

    frame.render_widget(Clear, popup);

    let [query_area, list_area] =
        Layout::vertical([Constraint::Length(3), Constraint::Min(3)]).areas(popup);

    frame.render_widget(
        Paragraph::new(format!("/{}", app.picker.query)).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" exit country "),
        ),
        query_area,
    );

    let matches = filter_countries(&app.picker.query);
    let items: Vec<ListItem> = matches
        .iter()
        .enumerate()
        .map(|(i, (code, name))| {
            // A country with no running exit is unpickable, so it reads dim.
            let exits = app.exit_total(&[code]);
            let style = if i == app.picker.selected {
                Style::default().fg(Color::Black).bg(Color::Cyan)
            } else if exits == Some(0) {
                Style::default().fg(Color::DarkGray)
            } else {
                Style::default()
            };
            let mark = if app.picker.marked.contains(*code) {
                'x'
            } else {
                ' '
            };
            let count = match exits {
                Some(n) => n.to_string(),
                None => String::new(),
            };
            ListItem::new(format!("[{mark}] {code}  {name:<18}{count}")).style(style)
        })
        .collect();

    frame.render_widget(
        List::new(items).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Tab marks · Enter applies "),
        ),
        list_area,
    );
}

/// Keybinds shown by the `?` overlay. Wording matches the README key table.
const HELP: &[(&str, &str)] = &[
    (
        "q / Esc",
        if proxy::SYSTEM {
            "quit (stops Tor, proxy off)"
        } else {
            "quit (stops Tor)"
        },
    ),
    ("e", "choose exit countries"),
    ("Tab", "in the picker: mark a country"),
    ("n", "new circuit (SIGNAL NEWNYM)"),
    ("r", "auto-rotate the circuit: off / 1m / 5m / 10m"),
    ("m", "show the circuit on a world map"),
    (
        "p",
        if proxy::SYSTEM {
            "toggle the Wi-Fi SOCKS proxy"
        } else {
            "no system proxy — apps use socks5h://127.0.0.1:9050"
        },
    ),
    ("s", "toggle StrictNodes"),
    ("t", "start / stop Tor"),
    ("?", "this help"),
];

fn render_help(frame: &mut Frame, area: Rect) {
    let height = HELP.len() as u16 + 2; // + borders
    let [_, middle, _] = Layout::vertical([
        Constraint::Fill(1),
        Constraint::Length(height),
        Constraint::Fill(1),
    ])
    .areas(area);
    let [_, popup, _] = Layout::horizontal([
        Constraint::Percentage(25),
        Constraint::Percentage(50),
        Constraint::Percentage(25),
    ])
    .areas(middle);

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Circuit;
    use crate::control::{Hop, Relay};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn hop(fp: &str) -> Hop {
        Hop {
            fp: fp.into(),
            nick: "relay".into(),
        }
    }

    /// The map must place the hops it knows and say which it could not, or a
    /// circuit through an unmapped relay would look like a shorter circuit.
    #[test]
    fn map_labels_known_hops_and_names_the_rest() {
        let mut app = App {
            show_map: true,
            ..App::default()
        };
        app.circuits.insert(
            1,
            Circuit {
                status: "BUILT".into(),
                path: vec![hop("GUARD"), hop("EXIT")],
            },
        );
        app.relays.insert(
            "GUARD".into(),
            Relay {
                nick: "guard".into(),
                ip: "10.0.0.1".into(),
                country: "de".into(),
            },
        );

        let mut terminal = Terminal::new(TestBackend::new(90, 30)).expect("test backend");
        terminal
            .draw(|frame| render(frame, &app))
            .expect("render the map");
        let screen: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect();

        assert!(screen.contains("not placed: ??"), "{screen}");
        assert!(screen.contains("DE"), "{screen}");
    }
}
