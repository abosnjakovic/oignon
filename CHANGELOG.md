# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.2](https://github.com/abosnjakovic/oignon/compare/v0.1.1...v0.1.2) - 2026-12-14

### Added

- *(bridges)* reach tor through the bundle's built-in bridges
- *(ui)* map the current circuit's hops on a world map
- *(rotate)* rotate the exit on a timer with the r key
- *(exits)* count exits per country from a consensus snapshot
- *(picker)* mark several exit countries with Tab
- *(status)* show bootstrap progress and an outdated-Tor warning
- *(linux)* run on Linux with an env-only proxy and the Linux Tor bundle

### Fixed

- *(proxy)* switch a leftover proxy off while Tor bootstraps
- *(proxy)* switch the proxy on only after bootstrap completes
- *(exits)* ignore internal circuits when naming the exit
- *(status)* verify the exit IP only after bootstrap completes
- *(exits)* take the relay snapshot only after bootstrap completes
- *(keys)* remove the s key, which never affected exit choice
- hash release assets via gh download, not the laggy CDN
- real asset hashes in v0.1.1 formula (were sha256 of 'Not Found')

### Other

- *(deps)* update yanked pin-project-lite to 0.2.19
- ignore .strap
- *(architecture)* cover the snapshot, circuit filter, new modules and tests
- *(fake-tor)* scripted fake Tor control port
- scaffold fake Tor control port module
- re-record demo gifs with oi binary and oignon title
- Update oignon formula to 0.1.1

## [0.1.1](https://github.com/abosnjakovic/oignon/compare/v0.1.0...v0.1.1) - 2026-08-14

### Fixed

- push formula with workflow token, not PAT

## [0.1.0](https://github.com/abosnjakovic/oignon/releases/tag/v0.1.0) - 2026-08-14

### Added

- install binary as shorthand oi
- [**breaking**] rename to oignon; ci, release, crates.io and homebrew publishing
- self-install pinned Tor Expert Bundle when tor missing; vpn-framing readme
- torrc optional — sane default flags when absent
- rustor owns tor lifecycle; t toggle; verified exit IP
- verified exit IP in header; t keybind docs
- daemon module owning the tor process
- ? help overlay and footer hint
- header shows the actual exit relay beside the configured country
- derive current exit relay from stream and circuit state
- main loop, key handling, reconnect with backoff
- ratatui rendering
- application state and country picker filter
- read and toggle the Wi-Fi SOCKS proxy
- authenticated async control client
- parse BW, CIRC and STREAM events
- parse COOKIEFILE from PROTOCOLINFO
- control protocol line framer

### Fixed

- release workflow bootstraps the first untagged version
- resolve relays for seeded circuits at connect
- seed pre-attach circuits; geoip flags for nix tor; docs and e2e results
- clear ghost circuits on reconnect; skip unattached streams; read exit config at connect
- detect idle disconnect via event channel closure
- byte-safe fingerprint truncation in circuit view
- abort reader task on handshake failure; time out and poison stalled commands
- flatten reader_task event branch
- reject non-ASCII status lines instead of panicking

### Other

- cargo fmt
- formal wiki-style pages; retire superpowers spec/plan dirs
- vhs demo gifs in readme
- tor lifecycle takeover
- tor lifecycle takeover
- exit display and help overlay
- actual exit display and help overlay
- trim over-wide visibility; fix stale proxy-read spec wording
- readme
- idle-disconnect fix; record Task 11 e2e results
- let-chains and struct-literal init in main loop; correct test count
- byte-safe fingerprint slice; fill_relay_cache helper
- poisoned-connection contract, reader-task abort, timeout test
- unnamed-relay test, split_once cookie parse
- cover unnamed relay hops; simplify cookie path parsing
- fix framer UTF-8 panic, correct lint gate and test counts
- dependencies and module skeleton
- rustor implementation
- rustor design
# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Entries are generated from Conventional Commits by
[release-plz](https://release-plz.dev) during the Release workflow.
