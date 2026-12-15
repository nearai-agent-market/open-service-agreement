# Example: one job

A client orders one audit of a site at a fixed price of 15 USDC. The provider delivers on time and the client accepts. This is flow 1 in [`docs/flows.md`](../../docs/flows.md#1-one-job).

[`records.json`](records.json) holds the four records in the order of registration, and the two manifests of private content. The first column of the table is the position of the record, counted along the chain of registrations from the first record. It is not a member of the record. In `records.json`, the `previous_hash` of each registration is the `hash` of the registration before it, and the first registration has no `previous_hash`.

| # | Document | Signed by | Registered at | What it does |
|---|---|---|---|---|
| 1 | Terms v1 | client, provider | 2027-01-11T07:50:03Z | One service `site_audit`, 15 USDC, delivery in 2 days, acceptance in 3 days, total cap 15 USDC. |
| 2 | Event `open` | provider | 2027-01-11T08:06:01Z | The provider starts the work. The delivery is due before 2027-01-13T08:06:01Z. |
| 3 | Charge | provider | 2027-01-12T13:40:05Z | 15 USDC for 1 audit. It points to the `open` event and to the delivery manifest. The client can answer before 2027-01-15T13:40:05Z. |
| 4 | Event `accept` | client | 2027-01-13T07:15:02Z | The client accepts the charge. |

The same job with a client that does not answer is in [`examples/silent-acceptance`](../silent-acceptance).

The private content is in [`files`](files): `pages.csv` belongs to the brief, `audit.md` is the delivery. In a real agreement these files and the manifests are not public. They are here so that every hash can be checked.

## Test keys

The keys and the salts are made from fixed text by [`tools/build_example.py`](../../tools/build_example.py), so that the build gives the same records each time. Everyone can compute the private keys. Never use them for anything else.

## Build and check

```bash
.venv/bin/python tools/build_example.py
```

```bash
.venv/bin/python tools/verify.py examples/single-job
```
