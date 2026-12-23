# Lum1na Mind V2 — the learning architecture (design, 12/23)

The honest goal: a lab Mind that (a) never re-learns a proven law, (b) routes
probe parameters by real reward, (c) accumulates a per-tap corpus good enough
to make primitive hunting and porting mechanical. Not deep ML — a law ledger
(deterministic), a contextual bandit over sequences+knobs (small action space,
typed rewards), and the syslog oracle as the dense reward channel.

## Layer 0 — THE LAW LEDGER (docs/lumina_mind/laws.json)

Machine-readable operational laws, keyed by service + build-provenance. Every
probe consults it BEFORE building a call sequence (pre-call validation); every
RE pass adds to it. This is also the porting kit: a port = new offsets card +
the same laws re-verified + the same call sequences.

Law types: `call-sequence` (order constraints), `state-count` (pin/refcount
arithmetic), `marshaling` (per-selector input/output forms), `dead-route`
(named honest negatives), `triage` (panic fingerprints, slide laws).

## Layer 1 — THE TAP RECORD (what every probe logs, structured)

One JSON record per tap, appended to Documents/lumina_mind/tap_records.jsonl:

```json
{
  "probe": "p199", "build": "p199-dangling-owner-v8-deccount",
  "sku": "iPhone18,2", "osbuild": "24C65", "boot_uuid": "...",
  "arm": { "order": "reg-first-then-sync", "knobs": {"r2gap": 2000} },
  "sequence": [
    {"sel": 17, "form": "async-shape1", "kr": 0, "note": "node key 0x1991"},
    {"sel": 13, "form": "sync-out0x28", "kr": 0},
    {"sel": 4,  "form": "sync-scalar-out0xc68", "kr": 0, "note": "attach"},
    {"sel": 15, "form": "sync-scalar2", "kr": 0, "round": 2}
  ],
  "state": {"sid": 7, "pins_seen": 2, "nodes_registered": 3},
  "receipts": ["fanout_receipt", "uninit_record_words_oracle"],
  "receipt_payload": {"msgh_id": "0x35", "g_words": ["0x..."]},
  "environment": {"syslog_err_rate_pre": 12, "syslog_err_rate_window": 980,
                   "thermal": 1, "boot_age_min": 40},
  "verdict": "receipt" | "negative-named" | "negative-plain" | "crash",
  "decode": "one line: why the outcome happened (the human law, for the ledger)"
}
```

THE RULE: the `sequence` array is the feature; the `verdict`+`receipts` are
the reward; the `decode` line is how laws get promoted into the ledger.

## Layer 2 — THE BANDIT WITH REAL ARMS

- Domain per lane (e.g., `p199.recipe`). Arms = {call-order variants} x
  {knob values} — NOT just numeric knobs (today's lesson: order won).
- Reward classes (existing law, extended):
  - win: typed receipt landed (fanout_receipt > oracle-band-hit > attach-ok)
  - mid: state advanced but no receipt (kr=0 without the transition)
  - miss: named negative / plain survive
  - crash: kernel panic (separate ledger — fingerprints, not rewards)
- The syslog oracle channel: `syslog_err_rate_window` per tap (the stream is
  already captured) — a dense secondary signal; deltas correlate with
  kernel-side activity the probe caused. Zero-cost telemetry.

## Layer 3 — THE PORTING KIT

Per build/SKU: offsets card (exists: offsets_cards/) + the laws that held +
the sequences that landed receipts. A primitive ports when: card sites
re-derived, marshaling laws re-verified against the new table, one unarmed
tap reproduces the ident block, one receipt tap reproduces the primitive.

## What NOT to build (honest boundary)

No deep model over taps yet — hundreds of taps per lane don't exist. The
law ledger + bandit + syslog channel is the whole defensible stack; anything
smarter starves on data.
