use crate::control::{Relay, TorEvent};
use std::collections::{BTreeMap, HashMap, VecDeque};

/// Samples retained for the bandwidth sparkline. Tor emits one BW event per
/// second, so this is two minutes of history.
pub const BW_HISTORY: usize = 120;

/// Which pane owns the keyboard.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    #[default]
    Main,
    Picker,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Circuit {
    pub status: String,
    pub path: Vec<crate::control::Hop>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamRow {
    pub status: String,
    pub circ: u32,
    pub target: String,
}

/// The country picker's transient UI state.
#[derive(Default)]
pub struct Picker {
    pub query: String,
    pub selected: usize,
}

#[derive(Default)]
pub struct App {
    pub connected: bool,
    /// Last message worth showing the user: an error, or a confirmation.
    pub status: Option<String>,
    /// (read, written) bytes per second, oldest first.
    pub bw: VecDeque<(u64, u64)>,
    pub circuits: BTreeMap<u32, Circuit>,
    pub streams: BTreeMap<u32, StreamRow>,
    pub relays: HashMap<String, Relay>,
    pub proxy_on: bool,
    pub exit_country: Option<String>,
    pub strict: bool,
    pub focus: Focus,
    pub picker: Picker,
    pub quit: bool,
}

impl App {
    /// Fold one Tor event into state.
    pub fn apply(&mut self, event: TorEvent) {
        match event {
            TorEvent::Bw { read, written } => {
                if self.bw.len() == BW_HISTORY {
                    self.bw.pop_front();
                }
                self.bw.push_back((read, written));
            }
            TorEvent::Circ { id, status, path } => {
                if matches!(status.as_str(), "CLOSED" | "FAILED") {
                    self.circuits.remove(&id);
                } else {
                    self.circuits.insert(id, Circuit { status, path });
                }
            }
            TorEvent::Stream { id, status, circ, target } => {
                if matches!(status.as_str(), "CLOSED" | "FAILED") {
                    self.streams.remove(&id);
                } else {
                    self.streams.insert(id, StreamRow { status, circ, target });
                }
            }
        }
    }

    /// Fingerprints seen in a circuit that we have no `Relay` for yet.
    pub fn unknown_fingerprints(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .circuits
            .values()
            .flat_map(|c| c.path.iter())
            .map(|h| h.fp.clone())
            .filter(|fp| !self.relays.contains_key(fp))
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

/// Exit countries offered by the picker.
///
/// The control protocol cannot report how many exits each country has, so no
/// counts are shown. If a country has no usable exit, Tor silently falls back
/// to another unless `StrictNodes` is set.
pub const COUNTRIES: &[(&str, &str)] = &[
    ("at", "Austria"),
    ("au", "Australia"),
    ("be", "Belgium"),
    ("bg", "Bulgaria"),
    ("br", "Brazil"),
    ("ca", "Canada"),
    ("ch", "Switzerland"),
    ("cz", "Czechia"),
    ("de", "Germany"),
    ("dk", "Denmark"),
    ("ee", "Estonia"),
    ("es", "Spain"),
    ("fi", "Finland"),
    ("fr", "France"),
    ("gb", "United Kingdom"),
    ("hk", "Hong Kong"),
    ("hu", "Hungary"),
    ("id", "Indonesia"),
    ("ie", "Ireland"),
    ("il", "Israel"),
    ("in", "India"),
    ("is", "Iceland"),
    ("it", "Italy"),
    ("jp", "Japan"),
    ("kr", "South Korea"),
    ("lt", "Lithuania"),
    ("lu", "Luxembourg"),
    ("lv", "Latvia"),
    ("md", "Moldova"),
    ("mx", "Mexico"),
    ("nl", "Netherlands"),
    ("no", "Norway"),
    ("nz", "New Zealand"),
    ("pl", "Poland"),
    ("pt", "Portugal"),
    ("ro", "Romania"),
    ("rs", "Serbia"),
    ("se", "Sweden"),
    ("sg", "Singapore"),
    ("sk", "Slovakia"),
    ("th", "Thailand"),
    ("tw", "Taiwan"),
    ("ua", "Ukraine"),
    ("us", "United States"),
    ("za", "South Africa"),
];

/// Case-insensitive substring match against either the code or the name.
pub fn filter_countries(query: &str) -> Vec<&'static (&'static str, &'static str)> {
    let q = query.to_lowercase();
    COUNTRIES
        .iter()
        .filter(|(code, name)| code.contains(&q) || name.to_lowercase().contains(&q))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::Hop;

    #[test]
    fn bandwidth_history_is_bounded_and_drops_oldest() {
        let mut app = App::default();
        for i in 0..(BW_HISTORY as u64 + 10) {
            app.apply(TorEvent::Bw { read: i, written: 0 });
        }
        assert_eq!(app.bw.len(), BW_HISTORY);
        // The first 10 samples were evicted, so the oldest surviving read is 10.
        assert_eq!(app.bw.front().unwrap().0, 10);
        assert_eq!(app.bw.back().unwrap().0, BW_HISTORY as u64 + 9);
    }

    #[test]
    fn built_circuit_is_stored_and_closed_circuit_is_removed() {
        let mut app = App::default();
        let path = vec![Hop { fp: "AAA".into(), nick: "guard".into() }];
        app.apply(TorEvent::Circ { id: 5, status: "BUILT".into(), path: path.clone() });
        assert_eq!(app.circuits.len(), 1);
        assert_eq!(app.circuits[&5].path, path);

        app.apply(TorEvent::Circ { id: 5, status: "CLOSED".into(), path });
        assert!(app.circuits.is_empty(), "a CLOSED circuit must not linger in the UI");
    }

    #[test]
    fn failed_stream_is_removed() {
        let mut app = App::default();
        app.apply(TorEvent::Stream { id: 1, status: "SUCCEEDED".into(), circ: 5, target: "a.com:443".into() });
        assert_eq!(app.streams.len(), 1);
        app.apply(TorEvent::Stream { id: 1, status: "FAILED".into(), circ: 5, target: "a.com:443".into() });
        assert!(app.streams.is_empty());
    }

    /// A circuit's fingerprints must be reported as needing geo lookup exactly
    /// once — otherwise every CIRC event re-queries Tor for the same guard.
    #[test]
    fn unknown_fingerprints_are_reported_once() {
        let mut app = App::default();
        app.apply(TorEvent::Circ {
            id: 5,
            status: "BUILT".into(),
            path: vec![
                Hop { fp: "AAA".into(), nick: "guard".into() },
                Hop { fp: "BBB".into(), nick: "exit".into() },
            ],
        });
        assert_eq!(app.unknown_fingerprints(), vec!["AAA".to_string(), "BBB".to_string()]);

        app.relays.insert("AAA".into(), Relay { nick: "guard".into(), ip: "1.2.3.4".into(), country: "de".into() });
        assert_eq!(app.unknown_fingerprints(), vec!["BBB".to_string()]);
    }

    #[test]
    fn picker_filters_by_code_or_name_case_insensitively() {
        let by_name = filter_countries("germ");
        assert_eq!(by_name, vec![&("de", "Germany")]);

        let by_code = filter_countries("CH");
        assert!(by_code.contains(&&("ch", "Switzerland")));
    }

    #[test]
    fn empty_query_returns_every_country() {
        assert_eq!(filter_countries("").len(), COUNTRIES.len());
    }
}
