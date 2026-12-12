# webhookcheck

Audit webhook receiver code for the verification gaps that turn a public
endpoint into anyone-can-fire-it: no signature check at all, `==` signature
compares, no timestamp/replay window, mutating handlers with no idempotency,
parse-before-verify, hardcoded endpoint secrets, and GET handlers on webhook
paths.

## Run

Node 20+, no dependencies:

```sh
node bin/webhookcheck.js check <receiver.js>
node bin/webhookcheck.js check <file> --json --fail-on-high
node webhookcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| W001 | high | webhook surface with no verify/signature/HMAC vocabulary |
| W002 | high | `(sig\|signature) ==` compare (not timing-safe) |
| W003 | high | no timestamp/tolerance/replay vocabulary |
| W004 | medium | mutating handler with no idempotency/dedupe vocabulary |
| W005 | medium | `JSON.parse(req.body)` before any verification |
| W006 | medium | `whsec_*`/secret literal (not env-sourced) |
| W007 | low | `app.get("...webhook...")` |
| W008 | low | file declares itself an example |

A `#` / `//` comment or `webhookcheck:ignore` / `intentional` marker
exempts line-scoped rules; verify/signature/idempotency vocabulary exempts
the file-scoped ones.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/webhookcheck.js check examples/sloppy.js
score=78 high=2 medium=0 low=1 pass=false
HIGH   W001 line 1 — no signature check
HIGH   W003 line 1 — no replay window
LOW    W008 self-declared example
```

## Tests

```sh
npm test
```

14 tests cover each rule's firing and non-firing case (verified receivers
stay silent, env-sourced secrets stay silent, `timingSafeEqual` compares
stay silent), multi-finding aggregation, scoring and formatting. The suite
caught two real bugs before packaging: W002's regex missed bare `sig`
(token match needed the full word `signature`), then over-fired on `sig =`
assignment — narrowed to `==`/`===`, both encoded as regression tests; and
W004 did not recognise event-id dedup (`seen(id)`) as idempotency.

## Limits

- Reads text with line-scoped regexes — no server, no sender, no replay
  harness.
- File-scoped rules reason over the whole file; a shared helper in another
  file reads as absent.
- A clean report means no obvious receiver gap, not "webhooks are safe".

## License

MIT
