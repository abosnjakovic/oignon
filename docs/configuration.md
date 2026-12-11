# Configuration

## torrc

No torrc is required. When `~/.config/tor/torrc` does not exist, oignon
starts Tor on its built-in defaults plus:

```
--SOCKSPort 9050 --ControlPort 9051 --CookieAuthentication 1
```

When the file exists it is used verbatim (`tor -f`), and it must expose the
same control port:

```
SOCKSPort 9050
ControlPort 9051
CookieAuthentication 1
```

`ControlPort` binds loopback only. Cookie authentication keeps any secret out
of dotfiles — the cookie is 32 random bytes regenerated in Tor's
`DataDirectory` on each start, and oignon reads its path from `PROTOCOLINFO`
rather than guessing, so a custom `DataDirectory` works unchanged. Never
configure `HashedControlPassword`, and never bind the control port to a
non-loopback address.

## GeoIP data

Relay countries (`[DE]`, `[US]`, …) come from Tor's own
`GETINFO ip-to-country/<ip>` lookups, which need the GeoIP databases. Some
packagings (Homebrew, Debian) ship them; **Nix's tor does not**, and without
them Tor answers `551 GeoIP data not loaded` and oignon shows `??` for every
relay.

If oignon installed the Tor Expert Bundle, its GeoIP data at
`~/.local/share/oignon/data/` is used automatically. Otherwise, fix once:

```
curl -o ~/.config/tor/geoip  https://gitlab.torproject.org/tpo/core/tor/-/raw/main/src/config/geoip
curl -o ~/.config/tor/geoip6 https://gitlab.torproject.org/tpo/core/tor/-/raw/main/src/config/geoip6
```

oignon passes `--GeoIPFile`/`--GeoIPv6File` to the Tor it spawns, preferring
the user's `~/.config/tor/` copies over the bundle's. A Tor started by
something else needs the equivalent lines in torrc, or a restart under
oignon (`t` twice).

## Bundled Tor

With no `tor` on PATH, oignon offers to download the official Tor Expert
Bundle into `~/.local/share/oignon/`. The pinned version is served by
`archive.torproject.org`, not `dist.torproject.org`, which carries current
releases only. The version and the per-OS, per-architecture sha256 are
pinned in `src/daemon.rs`; a checksum mismatch aborts the install. The
download is `tor-expert-bundle-{macos,linux}-{aarch64,x86_64}` — the pinned
version has no linux-aarch64 build, so that combination errors out. On
macOS the binaries ship unsigned and Apple Silicon refuses to run unsigned
arm64 code, so oignon ad-hoc signs them (`codesign -s -`) after extraction.
On Linux the bundled `tor` links its own `libevent`, so oignon spawns it
with `LD_LIBRARY_PATH=~/.local/share/oignon/tor`; running that binary by
hand without it fails with `libevent-2.1.so.7: cannot open shared object
file`. Updating means bumping the pinned version and hashes, or just
installing tor with your package manager — PATH always wins.

## Bridges

Where Tor itself is blocked, `oi --bridges obfs4` or `oi --bridges snowflake`
connects through a bridge instead of a public guard. A country code still
works alongside it: `oi --bridges obfs4 de`.

The bridge lines are the built-in ones the Tor Expert Bundle ships in
`~/.local/share/oignon/tor/pluggable_transports/pt_config.json`, the same
list Tor Browser offers. They are public, so a censor can block them; a
private bridge from [bridges.torproject.org](https://bridges.torproject.org)
belongs in torrc, which oignon uses verbatim when it exists.

Because only the bundle ships the transports, `--bridges` offers the bundle
download even when a `tor` is already on PATH — that PATH tor still runs the
daemon, and it gains the bundle's GeoIP data at the same time. oignon reads
`pt_config.json` and spawns Tor with:

```
--UseBridges 1
--ClientTransportPlugin "<transports> exec <pluggable_transports>/lyrebird"
--Bridge "<line>"   (one per bridge line; obfs4 has 7, snowflake 2)
```

`snowflake` runs on `lyrebird` too, but through its own plugin entry.
Repeated `--Bridge` arguments accumulate, and a command-line value replaces
the torrc's for the same option.

Bridges are spawn-time arguments, so `--bridges` with a Tor already running
exits with an error: stop that Tor and start again under oignon. The first
hop is then a bridge, which is not in the consensus — `GETINFO ns/id` answers
`552` for it — so it shows as `bridge [??]` while the later hops resolve
normally. The header shows `bridges: obfs4` for as long as that Tor runs.

## Proxy

On macOS oignon drives the system SOCKS proxy directly:

- read: `networksetup -getsocksfirewallproxy Wi-Fi`
- write: `networksetup -setsocksfirewallproxy Wi-Fi 127.0.0.1 9050` and
  `networksetup -setsocksfirewallproxystate Wi-Fi on|off`

State is read at startup and re-read after each change — never assumed. Any
`networksetup` failure surfaces its stderr in the status line.

On Linux there is no single system proxy setting worth writing, so oignon
touches none: the header shows `socks5h://127.0.0.1:9050` and you point
applications at it yourself, for example `curl --socks5-hostname
127.0.0.1:9050`, `ALL_PROXY=socks5h://127.0.0.1:9050`, or the browser's own
proxy settings. The `p` key prints that address instead of toggling
anything.

## Demo recordings

The gifs in the README are recorded with [vhs](https://github.com/charmbracelet/vhs);
the tape scripts live in `vhs/`. Re-record with:

```
vhs docs/vhs/dashboard.tape
```

Recording drives the real binary against a real Tor, so expect the Wi-Fi
proxy to flip on and off during a take.
