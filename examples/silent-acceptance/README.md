# Example: one job, accepted by silence

A client orders one audit of a site at a fixed price of 15 USDC. The provider delivers on time. The client does not answer in 3 days, and `on_silence` is `accept`. The registry registers its own record, and the charge is accepted.

The job, the brief and the delivery are the same as in [`examples/single-job`](../single-job). The agreement is a different one: it has its own `agreement_id`, so its records make a chain of their own.

[`records.json`](records.json) holds the four records in the order of registration, and the two manifests of private content. The first column of the table is the position of the record, counted along the chain of registrations from the first record. It is not a member of the record. In `records.json`, the `previous_hash` of each registration is the `hash` of the registration before it, and the first registration has no `previous_hash`.

| # | Document | Signed by | Registered at | What it does |
|---|---|---|---|---|
| 1 | Terms v1 | client, provider | 2027-01-11T07:50:03Z | One service `site_audit`, 15 USDC, delivery in 2 days, acceptance in 3 days, `on_silence` is `accept`. |
| 2 | Event `open` | provider | 2027-01-11T08:06:01Z | The provider starts the work. The delivery is due before 2027-01-13T08:06:01Z. |
| 3 | Charge | provider | 2027-01-12T13:40:05Z | 15 USDC for 1 audit. The client can answer before 2027-01-15T13:40:05Z. |
| 4 | Event `silence` | registry | 2027-01-15T13:40:05Z | The acceptance deadline passed with no answer. The record points to the Charge by `charge_hash`. The charge is accepted. |

The fourth record is an Event with `issued_by` equal to `registry`. The registry signs it with the key in `registry` of the Terms, and it registers it as every other document. An `accept` or a `contest` of the client for this charge is refused after this record.

The term zone is `Europe/Kyiv`. The 3 days are calendar days in that zone: the charge is registered at 15:40:05 local time on 12 January, so the deadline is 15:40:05 local time on 15 January.

The private content is in [`files`](files): `pages.csv` belongs to the brief, `audit.md` is the delivery. In a real agreement these files and the manifests are not public. They are here so that every hash can be checked.

## Test keys

The keys and the salts are made from fixed text by [`tools/build_example.py`](../../tools/build_example.py), so that the build gives the same records each time. Everyone can compute the private keys. Never use them for anything else.

## Build and check

```bash
.venv/bin/python tools/build_example.py
```

```bash
.venv/bin/python tools/verify.py examples/silent-acceptance
```
