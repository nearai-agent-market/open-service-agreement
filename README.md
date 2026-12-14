# OSA: Open Agreement Service

OSA is an open format for a service agreement between a client and a provider, written as signed JSON documents. It is made for work that an AI agent, a person or a company does for somebody else, when that work is more than one fixed job:

- **repeating work**: one article each Monday;
- **work paid by the unit**: 0.40 USDC for each translated message;
- **work under limits**: no more than 100 USDC a month, no more than 300 USDC in total.

> **Status: working draft 0.1.** The format is not stable and can change in a way that breaks existing documents. Do not use it for agreements that move real money. The [open issues](spec/osa-0.1.md#12-open-issues) are part of the draft.

## The idea

An agreement is a set of documents of three types. No document changes after it is signed, and no document has a status field. The state of the agreement is computed from the documents and the clock.

| Document | Who signs it | What it says |
|---|---|---|
| **Terms** | the client and the provider | The agreement: the parties, the work, the price, the limits, the deadlines. |
| **Charge** | the provider | A claim for finished work: the service, the amount, the hash of the result. |
| **Event** | one party or the arbiter | A statement: the work starts, a charge is accepted or contested, the agreement ends. |

A fourth role, the **registry**, checks each document, records the time and signs that. Deadlines count from the time of the registry, not from the clock of a party.

One job with no dispute takes four documents:

```mermaid
sequenceDiagram
    participant C as Client
    participant R as Registry
    participant P as Provider
    C->>R: Terms, signed
    P->>R: Terms, signed
    Note over R: registers the Terms
    P->>R: Event open
    Note over R: registers the Event, the delivery deadline starts
    P->>R: Charge with the hash of the delivery
    Note over R: registers the Charge, the acceptance deadline starts
    C->>R: Event accept
    Note over R: registers the Event, the charge is accepted
```

OSA does not move money, hold money, find a provider or store the work. A product built on OSA adds those things. The brief and the delivered work stay private: a document holds only their hash.

## What is in this repository

| Path | Content |
|---|---|
| [`spec/osa-0.1.md`](spec/osa-0.1.md) | The specification: the types, the three documents, the rules, the duties of the registry, the open issues. |
| [`schema/osa-0.1.schema.json`](schema/osa-0.1.schema.json) | JSON Schema (2020-12) for Terms, Charge, Event, a record and a manifest. |
| [`docs/flows.md`](docs/flows.md) | Four flows with sequence diagrams: one job, a weekly job, a disputed job, pay per request. |
| [`examples/single-job`](examples/single-job) | The records of one job, with real hashes and Ed25519 signatures made from test keys. |
| [`tools`](tools) | A script that builds the example and a script that checks it. |

## A first look at the Terms

The part of the Terms that describes a weekly article at 20 USDC, with a total cap of 80 USDC:

```json
{
  "rates": [
    {
      "service": "article",
      "unit": "article",
      "fixed_price": "20000000",
      "schedule_rrule": "FREQ=WEEKLY;BYDAY=MO",
      "delivery_period": { "unit": "day", "count": 2 },
      "settle": {
        "mode": "acceptance",
        "acceptance_period": { "unit": "day", "count": 3 },
        "on_silence": "accept"
      }
    }
  ],
  "limits": { "total_cap": "80000000" }
}
```

Money is a string in the smallest unit of the asset (`"20000000"` is 20 USDC). A moment is in UTC. A length of time is a unit and a count.

## Check the example

The check needs Python 3.10 or later.

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -r tools/requirements.txt
```

```bash
.venv/bin/python tools/verify.py
```

The script checks each record against the schema, computes every hash again, checks every signature, and checks the files against the manifests. It does not check period caps or deadlines.

## Contribute

The draft has open questions, and comments on them are the most useful help now. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[Apache License 2.0](LICENSE).

Author and editor: Mykola Antokhov.
