use crate::control::{Relay, Snapshot, TorEvent};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use tokio::time::{Duration, Instant};

/// Samples retained for the bandwidth sparkline. Tor emits one BW event per
/// second, so this is two minutes of history.
const BW_HISTORY: usize = 120;

/// Auto-rotate intervals the `r` key cycles through, in order. `None` is off.
const ROTATE_CYCLE: [Option<Duration>; 4] = [
    None,
    Some(Duration::from_secs(60)),
    Some(Duration::from_secs(5 * 60)),
    Some(Duration::from_secs(10 * 60)),
];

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
    /// User streams can leave through it; see `TorEvent::Circ`.
    pub exit_traffic: bool,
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
    /// Country codes ticked with Tab, applied together on Enter. Held apart
    /// from the query so marks survive retyping the filter.
    pub marked: BTreeSet<String>,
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
    pub focus: Focus,
    pub picker: Picker,
    pub quit: bool,
    pub show_help: bool,
    /// The circuits pane shows the world map instead, toggled with `m`.
    pub show_map: bool,
    /// Exit IP confirmed via check.torproject.org, through Tor itself.
    pub external_ip: Option<String>,
    /// A verify fetch is in flight.
    pub verifying: bool,
    /// Tor's bootstrap percentage. Below 100 the header shows progress in
    /// place of "tor connected".
    pub bootstrap_progress: u8,
    /// Tor's own phrase for the current bootstrap phase.
    pub bootstrap_summary: String,
    /// Set when Tor's own version check says this build is behind.
    pub version_warning: Option<String>,
    /// Running exits per country, from the last consensus snapshot. `None`
    /// until the first snapshot lands: no counts known is not zero counts.
    pub exit_counts: Option<BTreeMap<String, usize>>,
    /// Tor has no GeoIP database, so no country code matches any relay.
    pub no_geoip: bool,
    /// Auto-rotate interval, `None` when off.
    pub rotate_every: Option<Duration>,
    /// When the next automatic NEWNYM is due. `None` while rotation is off.
    pub rotate_at: Option<Instant>,
    /// The bridge transport Tor was started with, from `--bridges`.
    pub bridges: Option<String>,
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
            TorEvent::Circ {
                id,
                status,
                path,
                exit_traffic,
            } => {
                if matches!(status.as_str(), "CLOSED" | "FAILED") {
                    self.circuits.remove(&id);
                } else {
                    self.circuits.insert(
                        id,
                        Circuit {
                            status,
                            path,
                            exit_traffic,
                        },
                    );
                }
            }
            TorEvent::Stream {
                id,
                status,
                circ,
                target,
            } => {
                if matches!(status.as_str(), "CLOSED" | "FAILED") {
                    self.streams.remove(&id);
                } else {
                    self.streams.insert(
                        id,
                        StreamRow {
                            status,
                            circ,
                            target,
                        },
                    );
                }
            }
            TorEvent::Bootstrap { progress, summary } => {
                self.bootstrap_progress = progress;
                self.bootstrap_summary = summary;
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

    /// Forget per-connection state after a reconnect.
    ///
    /// Circuit and stream IDs are meaningless across control connections, and
    /// their CLOSED events were missed while down — keeping them would show
    /// ghost circuits forever. The relay cache is keyed by fingerprint and
    /// stays valid. Bootstrap and version come from the new Tor: a restarted
    /// one may be mid-bootstrap, and showing the old 100 % would claim a
    /// working connection that is not there yet.
    pub fn on_reconnect(&mut self) {
        self.circuits.clear();
        self.streams.clear();
        self.bootstrap_progress = 0;
        self.bootstrap_summary.clear();
        self.version_warning = None;
    }

    /// The circuit traffic currently uses.
    ///
    /// Prefers the newest stream's circuit — that is where traffic actually
    /// flows — and falls back to the newest BUILT circuit. Only circuits user
    /// traffic can exit through count: an internal or directory circuit ends
    /// at an arbitrary relay. `None` when neither exists.
    pub fn current_circuit(&self) -> Option<&Circuit> {
        // Newest first, skipping streams that are unattached (`circ` 0) or
        // point at a circuit we never saw.
        self.streams
            .values()
            .rev()
            .find_map(|s| self.circuits.get(&s.circ).filter(|c| c.exit_traffic))
            .or_else(|| {
                self.circuits
                    .values()
                    .rev()
                    .find(|c| c.exit_traffic && c.status == "BUILT")
            })
    }

    /// Fingerprint of the exit relay traffic currently uses.
    pub fn current_exit(&self) -> Option<&str> {
        self.current_circuit()?
            .path
            .last()
            .map(|hop| hop.fp.as_str())
    }

    /// Open the picker, ticking the countries already configured.
    pub fn open_picker(&mut self) {
        self.picker = Picker {
            marked: self
                .exit_country
                .iter()
                .flat_map(|list| list.split(','))
                .map(str::to_string)
                .collect(),
            ..Picker::default()
        };
        self.focus = Focus::Picker;
    }

    /// Fold a consensus snapshot into state. Its entries win over the cache:
    /// a refresh carries the relay's current address and country.
    pub fn apply_snapshot(&mut self, snapshot: Snapshot) {
        let total = snapshot.relays.len();
        self.relays.extend(snapshot.relays);
        self.exit_counts = Some(snapshot.exit_counts);
        self.no_geoip = snapshot.no_geoip;
        self.status = Some(format!(
            "{total} relays, {} exits in {:.1}s",
            snapshot.exits,
            snapshot.took.as_secs_f32()
        ));
    }

    /// Running exits known across a country set, or `None` while no snapshot
    /// has arrived. `ExitNodes` is a hard filter — Tor builds no exit circuit
    /// at all when the set holds no running exit — so a total of zero is a
    /// dead configuration, while an unknown total must block nothing.
    pub fn exit_total(&self, countries: &[&str]) -> Option<usize> {
        let counts = self.exit_counts.as_ref()?;
        Some(
            countries
                .iter()
                .map(|cc| counts.get(*cc).copied().unwrap_or(0))
                .sum(),
        )
    }

    /// Why the configured set can carry no traffic, for the header.
    pub fn no_exit_warning(&self) -> Option<String> {
        let want = self.exit_country.as_deref()?;
        let codes: Vec<&str> = want.split(',').collect();
        (self.exit_total(&codes)? == 0).then(|| format!("no exits for {want}"))
    }

    /// The reason a country set must not be applied, if there is one.
    pub fn exit_refusal(&self, countries: &[&str]) -> Option<String> {
        if self.exit_total(countries)? != 0 {
            return None;
        }
        Some(if self.no_geoip {
            "tor has no GeoIP data, so country exits would match no relay".to_string()
        } else {
            format!(
                "no running exits in {} — nothing would leave Tor",
                countries.join(",")
            )
        })
    }

    /// Advance the `r` cycle: off, 1 min, 5 min, 10 min, off. Choosing an
    /// interval starts its countdown from `now`.
    pub fn cycle_rotate(&mut self, now: Instant) {
        let current = ROTATE_CYCLE
            .iter()
            .position(|every| *every == self.rotate_every)
            .unwrap_or(0);
        self.rotate_every = ROTATE_CYCLE[(current + 1) % ROTATE_CYCLE.len()];
        self.rotate_restart(now);
    }

    /// Start the countdown again. A manual NEWNYM, an exit change or a
    /// reconnect has just given us fresh circuits, so the next rotation is a
    /// full interval away rather than whatever was left of the old one.
    pub fn rotate_restart(&mut self, now: Instant) {
        self.rotate_at = self.rotate_every.map(|every| now + every);
    }

    /// Whether an automatic NEWNYM is due, claiming the slot if it is.
    ///
    /// The next one is scheduled a full interval from `now`, not from the
    /// missed deadline, so time spent disconnected cannot queue up a burst of
    /// rotations for the moment we come back.
    pub fn rotate_due(&mut self, now: Instant) -> bool {
        if !self.rotate_at.is_some_and(|at| now >= at) {
            return false;
        }
        self.rotate_restart(now);
        true
    }
}

/// Exit countries offered by the picker.
///
/// The snapshot counts each one's running exits; a country with none gets no
/// exit circuit at all, because `ExitNodes` is a hard filter.
pub(crate) const COUNTRIES: &[(&str, &str)] = &[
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
            app.apply(TorEvent::Bw {
                read: i,
                written: 0,
            });
        }
        assert_eq!(app.bw.len(), BW_HISTORY);
        // The first 10 samples were evicted, so the oldest surviving read is 10.
        assert_eq!(app.bw.front().unwrap().0, 10);
        assert_eq!(app.bw.back().unwrap().0, BW_HISTORY as u64 + 9);
    }

    #[test]
    fn built_circuit_is_stored_and_closed_circuit_is_removed() {
        let mut app = App::default();
        let path = vec![Hop {
            fp: "AAA".into(),
            nick: "guard".into(),
        }];
        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 5,
            status: "BUILT".into(),
            path: path.clone(),
        });
        assert_eq!(app.circuits.len(), 1);
        assert_eq!(app.circuits[&5].path, path);

        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 5,
            status: "CLOSED".into(),
            path,
        });
        assert!(
            app.circuits.is_empty(),
            "a CLOSED circuit must not linger in the UI"
        );
    }

    #[test]
    fn failed_stream_is_removed() {
        let mut app = App::default();
        app.apply(TorEvent::Stream {
            id: 1,
            status: "SUCCEEDED".into(),
            circ: 5,
            target: "a.com:443".into(),
        });
        assert_eq!(app.streams.len(), 1);
        app.apply(TorEvent::Stream {
            id: 1,
            status: "FAILED".into(),
            circ: 5,
            target: "a.com:443".into(),
        });
        assert!(app.streams.is_empty());
    }

    /// A circuit's fingerprints must be reported as needing geo lookup exactly
    /// once — otherwise every CIRC event re-queries Tor for the same guard.
    #[test]
    fn unknown_fingerprints_are_reported_once() {
        let mut app = App::default();
        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 5,
            status: "BUILT".into(),
            path: vec![
                Hop {
                    fp: "AAA".into(),
                    nick: "guard".into(),
                },
                Hop {
                    fp: "BBB".into(),
                    nick: "exit".into(),
                },
            ],
        });
        assert_eq!(
            app.unknown_fingerprints(),
            vec!["AAA".to_string(), "BBB".to_string()]
        );

        app.relays.insert(
            "AAA".into(),
            Relay {
                nick: "guard".into(),
                ip: "1.2.3.4".into(),
                country: "de".into(),
            },
        );
        assert_eq!(app.unknown_fingerprints(), vec!["BBB".to_string()]);
    }

    /// The exit shown must be the one traffic uses: the newest stream's
    /// circuit beats a newer circuit no stream is attached to.
    #[test]
    fn current_exit_prefers_stream_circuit_over_newer_idle_circuit() {
        let mut app = App::default();
        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 1,
            status: "BUILT".into(),
            path: vec![
                Hop {
                    fp: "GUARD1".into(),
                    nick: "g1".into(),
                },
                Hop {
                    fp: "EXIT1".into(),
                    nick: "e1".into(),
                },
            ],
        });
        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 2,
            status: "BUILT".into(),
            path: vec![
                Hop {
                    fp: "GUARD2".into(),
                    nick: "g2".into(),
                },
                Hop {
                    fp: "EXIT2".into(),
                    nick: "e2".into(),
                },
            ],
        });
        app.apply(TorEvent::Stream {
            id: 7,
            status: "SUCCEEDED".into(),
            circ: 1,
            target: "a.com:443".into(),
        });
        assert_eq!(app.current_exit(), Some("EXIT1"));
    }

    /// The header named an internal circuit's last hop (a French relay) as
    /// the exit while traffic left through Germany: neither a newer internal
    /// circuit nor a directory stream on one may move the exit. Conflux legs
    /// arrive as CONFLUX_UNLINKED and still carry user streams.
    #[test]
    fn current_exit_ignores_circuits_user_traffic_cannot_leave_through() {
        let mut app = App::default();
        let mut feed =
            |line: &str| app.apply(crate::control::parse_event(line).expect("a real event line"));
        feed("CIRC 1 BUILT $GUARD~g,$MID~m,$EXIT~e PURPOSE=CONFLUX_UNLINKED");
        feed("STREAM 9 SUCCEEDED 1 example.com:443");
        feed(
            "CIRC 2 BUILT $GUARD~g,$MID~m,$INTERNAL~i BUILD_FLAGS=IS_INTERNAL,NEED_CAPACITY PURPOSE=GENERAL",
        );
        feed("CIRC 3 BUILT $GUARD~g BUILD_FLAGS=ONEHOP_TUNNEL PURPOSE=GENERAL");
        feed("STREAM 10 SUCCEEDED 2 dir:0");
        assert_eq!(app.current_exit(), Some("EXIT"));
    }

    #[test]
    fn current_exit_falls_back_to_newest_built_circuit_without_streams() {
        let mut app = App::default();
        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 1,
            status: "BUILT".into(),
            path: vec![Hop {
                fp: "EXIT1".into(),
                nick: "e1".into(),
            }],
        });
        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 2,
            status: "BUILT".into(),
            path: vec![Hop {
                fp: "EXIT2".into(),
                nick: "e2".into(),
            }],
        });
        // EXTENDED circuits are not usable exits yet.
        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 3,
            status: "EXTENDED".into(),
            path: vec![Hop {
                fp: "EXIT3".into(),
                nick: "e3".into(),
            }],
        });
        assert_eq!(app.current_exit(), Some("EXIT2"));
    }

    #[test]
    fn current_exit_is_none_with_no_circuits() {
        assert_eq!(App::default().current_exit(), None);
    }

    /// A brand-new stream is unattached (`circ` 0) until Tor picks a circuit.
    /// It must not hide the circuit that older, attached streams still use.
    #[test]
    fn current_exit_skips_unattached_streams() {
        let mut app = App::default();
        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 1,
            status: "BUILT".into(),
            path: vec![Hop {
                fp: "EXIT1".into(),
                nick: "e1".into(),
            }],
        });
        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 2,
            status: "BUILT".into(),
            path: vec![Hop {
                fp: "EXIT2".into(),
                nick: "e2".into(),
            }],
        });
        app.apply(TorEvent::Stream {
            id: 7,
            status: "SUCCEEDED".into(),
            circ: 1,
            target: "a.com:443".into(),
        });
        app.apply(TorEvent::Stream {
            id: 8,
            status: "NEW".into(),
            circ: 0,
            target: "b.com:443".into(),
        });
        assert_eq!(app.current_exit(), Some("EXIT1"));
    }

    /// A stream can reference a circuit oignon never saw (raced a CLOSED).
    /// That must not hide a perfectly good BUILT circuit.
    #[test]
    fn current_exit_with_unknown_stream_circuit_falls_back_to_built() {
        let mut app = App::default();
        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 2,
            status: "BUILT".into(),
            path: vec![Hop {
                fp: "EXIT2".into(),
                nick: "e2".into(),
            }],
        });
        app.apply(TorEvent::Stream {
            id: 7,
            status: "SUCCEEDED".into(),
            circ: 99,
            target: "a.com:443".into(),
        });
        assert_eq!(app.current_exit(), Some("EXIT2"));
    }

    /// Reconnect must drop circuits and streams (their CLOSED events were
    /// missed while down) but keep the relay cache (keyed by fingerprint,
    /// still valid).
    #[test]
    fn reconnect_clears_circuits_and_streams_but_keeps_relays() {
        let mut app = App::default();
        app.apply(TorEvent::Circ {
            exit_traffic: true,
            id: 5,
            status: "BUILT".into(),
            path: vec![Hop {
                fp: "AAA".into(),
                nick: "g".into(),
            }],
        });
        app.apply(TorEvent::Stream {
            id: 1,
            status: "SUCCEEDED".into(),
            circ: 5,
            target: "a.com:443".into(),
        });
        app.relays.insert(
            "AAA".into(),
            Relay {
                nick: "g".into(),
                ip: "1.2.3.4".into(),
                country: "de".into(),
            },
        );

        app.on_reconnect();

        assert!(app.circuits.is_empty());
        assert!(app.streams.is_empty());
        assert_eq!(app.relays.len(), 1);
        assert_eq!(app.current_exit(), None);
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

    #[test]
    fn r_cycles_off_one_five_ten_and_back_to_off() {
        let mut app = App::default();
        let now = Instant::now();
        let mut seen = Vec::new();
        for _ in 0..5 {
            app.cycle_rotate(now);
            seen.push(app.rotate_every.map(|every| every.as_secs()));
        }
        assert_eq!(seen, vec![Some(60), Some(300), Some(600), None, Some(60)]);
    }

    #[test]
    fn choosing_an_interval_counts_from_now_and_off_never_fires() {
        let mut app = App::default();
        let now = Instant::now();
        app.cycle_rotate(now); // 1 min
        assert!(!app.rotate_due(now + Duration::from_secs(59)));
        assert!(app.rotate_due(now + Duration::from_secs(60)));

        app.rotate_every = None;
        app.rotate_restart(now);
        assert!(
            !app.rotate_due(now + Duration::from_secs(60 * 60)),
            "rotation off must never fire, however long oignon runs"
        );
    }

    #[test]
    fn a_due_rotation_schedules_the_next_a_full_interval_later() {
        let mut app = App::default();
        let now = Instant::now();
        app.cycle_rotate(now); // 1 min
        // Ten minutes disconnected: the deadline is long past, but coming back
        // must cost one rotation, not the ten that were missed.
        let back = now + Duration::from_secs(600);
        assert!(app.rotate_due(back));
        assert!(!app.rotate_due(back));
        assert!(!app.rotate_due(back + Duration::from_secs(59)));
        assert!(app.rotate_due(back + Duration::from_secs(60)));
    }

    #[test]
    fn a_manual_newnym_pushes_the_next_rotation_a_full_interval_out() {
        let mut app = App::default();
        let now = Instant::now();
        app.cycle_rotate(now); // 1 min
        // The user pressed `n` at 50 s; rotating 10 s later would be pointless.
        let manual = now + Duration::from_secs(50);
        app.rotate_restart(manual);
        assert!(!app.rotate_due(now + Duration::from_secs(60)));
        assert!(app.rotate_due(manual + Duration::from_secs(60)));
    }
}
