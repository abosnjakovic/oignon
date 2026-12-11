# The control protocol

oignon speaks Tor's control protocol over TCP to `127.0.0.1:9051`. The parser
is hand-rolled (~150 lines) and unit-tested; see [architecture.md](architecture.md)
for why no crate is used.

## Reply framing

A reply is a sequence of lines sharing a status code:

- `250-key=value` — continuation line
- `250+key=` — begins a multiline block, terminated by a lone `.`
- `250 OK` — final line, ends the reply
- `650 ...` — an unsolicited asynchronous event, which may arrive at any
  time, including between a command being sent and its reply arriving

The framer treats `650` lines as events regardless of where they appear, and
does not confuse a `.` terminating a multiline block with a `.` inside one —
Tor dot-stuffs, so a literal leading `.` arrives doubled. A status line whose
fourth byte falls inside a multi-byte character is dropped, not panicked on.

## Connection sequence

1. `PROTOCOLINFO 1` → read `COOKIEFILE="/path/to/control_auth_cookie"`
2. Read those 32 bytes, hex-encode them
3. `AUTHENTICATE <hex>`
4. `SETEVENTS BW CIRC STREAM STATUS_CLIENT`
5. `GETCONF ExitNodes StrictNodes` — so the header's `want:` starts truthful.
   Unset keys come back bare (`ExitNodes`, no `=`), meaning "no exit
   configured", not an empty one.
6. `GETINFO circuit-status` — circuits built before the subscription emit no
   CIRC events, so they are seeded from this snapshot (each line re-parsed as
   a synthetic `CIRC` event), and their relays resolved immediately.
7. `GETINFO status/bootstrap-phase status/version/current` — the bootstrap
   notices that fired before the subscription are gone, so progress is seeded
   from the phase (its value is a `STATUS_CLIENT` payload without the
   keyword). The version word is Tor's own verdict: `old`, `unrecommended`
   and `obsolete` put a yellow `tor <word>` in the header, while `new`,
   `recommended`, `experimental` and `unknown` do not.

The cookie path is read from Tor rather than assumed: guessing
`~/.tor/control_auth_cookie` works until the day `DataDirectory` is set. One
round trip buys correctness.

## Events consumed

| Event | Shape | Feeds |
|---|---|---|
| `BW` | `650 BW <read> <written>`, once per second | bandwidth sparklines |
| `CIRC` | `650 CIRC <id> <status> $fp~nick,... PURPOSE=...` | circuits pane |
| `STREAM` | `650 STREAM <id> <status> <circ_id> <target>` | streams table |
| `STATUS_CLIENT` | `650 STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=45 TAG=… SUMMARY="…"` | bootstrap progress in the header |

Only `BOOTSTRAP` is read from `STATUS_CLIENT`; other actions, such as
`CIRCUIT_ESTABLISHED`, are ignored. `SUMMARY` is quoted and holds spaces.

Streams with status `NEW` carry `circ=0` — they are unattached until Tor
picks a circuit, and the exit derivation skips them.

## Relay geo data

`CIRC` gives fingerprints, not locations. For each unseen fingerprint:

1. `GETINFO ns/id/<fp>` → the `r` line carries nickname and IP
2. `GETINFO ip-to-country/<ip>` → two-letter country code from Tor's GeoIP
   database (see [configuration.md](configuration.md) — without the GeoIP
   files this answers `551` and oignon shows `??`)

Results are cached by fingerprint. The same guard appears in every circuit,
so the cache settles quickly.

## Changing exit country

```
SETCONF ExitNodes={de}
SIGNAL NEWNYM
```

`SETCONF` alone changes configuration but does not move existing circuits —
they keep their old exit until they expire. `SIGNAL NEWNYM` forces new
streams onto new circuits. Omitting it produces the classic "I changed
country and my IP didn't change" bug.

`StrictNodes` defaults to `0`: if the requested country has no usable exit,
Tor silently falls back to another country. The `s` key sets `StrictNodes 1`
for users who would rather fail than exit through an unintended country.

The country picker ships a static ISO 3166-1 alpha-2 list with no per-country
exit counts — the control protocol cannot answer "how many exits are in
Germany", and geo-locating the whole consensus (or calling onionoo) is not
worth it. Tor's fallback covers empty countries.

## Failure semantics

A command timeout or I/O failure *poisons* the connection: the command may
already have reached Tor, so a late reply would desynchronise the next
command. A poisoned connection is dropped and the reconnect loop (exponential
backoff, capped at 30 s) takes over. Every failure is rendered — a
disconnect banner, Tor's own error text for rejected commands — never
swallowed.
