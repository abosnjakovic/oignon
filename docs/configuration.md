# Configuration

## torrc

No torrc is required. When `~/.config/tor/torrc` does not exist, rustor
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
`DataDirectory` on each start, and rustor reads its path from `PROTOCOLINFO`
rather than guessing, so a custom `DataDirectory` works unchanged. Never
configure `HashedControlPassword`, and never bind the control port to a
non-loopback address.

## GeoIP data

Relay countries (`[DE]`, `[US]`, …) come from Tor's own
`GETINFO ip-to-country/<ip>` lookups, which need the GeoIP databases. Some
packagings (Homebrew, Debian) ship them; **Nix's tor does not**, and without
them Tor answers `551 GeoIP data not loaded` and rustor shows `??` for every
relay.

Fix once:

```
curl -o ~/.config/tor/geoip  https://gitlab.torproject.org/tpo/core/tor/-/raw/main/src/config/geoip
curl -o ~/.config/tor/geoip6 https://gitlab.torproject.org/tpo/core/tor/-/raw/main/src/config/geoip6
```

When these files exist, rustor passes `--GeoIPFile`/`--GeoIPv6File` to the
Tor it spawns automatically. A Tor started by something else needs the
equivalent lines in torrc, or a restart under rustor (`t` twice).

## macOS proxy

rustor drives the system SOCKS proxy directly:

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
