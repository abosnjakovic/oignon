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
Bundle from `dist.torproject.org` into `~/.local/share/oignon/`. The version
and per-architecture sha256 are pinned in `src/daemon.rs`; a checksum
mismatch aborts the install. The binaries ship unsigned and Apple Silicon
refuses to run unsigned arm64 code, so oignon ad-hoc signs them
(`codesign -s -`) after extraction. Updating means bumping the pinned
version and hashes, or just installing tor with your package manager — PATH
always wins.

## macOS proxy

oignon drives the system SOCKS proxy directly:

- read: `networksetup -getsocksfirewallproxy Wi-Fi`
- write: `networksetup -setsocksfirewallproxy Wi-Fi 127.0.0.1 9050` and
  `networksetup -setsocksfirewallproxystate Wi-Fi on|off`

State is read at startup and re-read after each change — never assumed. Any
`networksetup` failure surfaces its stderr in the status line.

## Demo recordings

The gifs in the README are recorded with [vhs](https://github.com/charmbracelet/vhs);
the tape scripts live in `vhs/`. Re-record with:

```
vhs docs/vhs/dashboard.tape
```

Recording drives the real binary against a real Tor, so expect the Wi-Fi
proxy to flip on and off during a take.
