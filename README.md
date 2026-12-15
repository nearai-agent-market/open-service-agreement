# OSA: Open Service Agreement

OSA is an open format for a service agreement between a client and a provider, written as signed JSON documents. It is made for work that an AI agent, a person or a company does for somebody else, when that work is more than one fixed job:

- **repeating work**: one article each Monday;
- **work paid by the unit**: 0.40 USDC for each translated message;
- **work under limits**: no more than 100 USDC a month, no more than 300 USDC in total.

> **Status: working draft 0.1.** The format is not stable and can change in a way that breaks existing documents. The [open issues](spec/osa-0.1.md#12-open-issues) are part of the draft.

## The idea

An agreement is a set of documents of three types. No document changes after it is signed, and no document has a status field. The state of the agreement is computed from the documents and the clock.

| Document | Who signs it | What it says |
|---|---|---|
| **Terms** | the client and the provider | The agreement: the parties, the work, the price, the limits, the deadlines. |
| **Charge** | the provider | A claim for finished work: the service, the amount, the hash of the result. |
| **Event** | one party, the arbiter or the registry | A statement: the work starts, a charge is accepted or contested, a deadline passed with no answer, the agreement ends. |

A fourth role, the **registry**, checks each document, records the time, links the record to the record before it and signs that. The records of an agreement thus make one chain. Deadlines count from the time of the registry, not from the clock of a party. When a deadline passes with no answer, the registry registers its own record, so that silence is also a document.

Each party signs by a method. A party can sign with a key of its own or with a NEAR wallet. A party that has no key, for example a person who signs in to a product with a password, has an **attester**: an organisation that states in each record that the party approved the document.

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
| [`methods`](methods) | The methods by which a role signs, one file for each method: [`ed25519`](methods/ed25519.md), [`attested`](methods/attested.md) and [`nep413`](methods/nep413.md). Each file is a part of the specification. |
| [`schema/osa-0.1.schema.json`](schema/osa-0.1.schema.json) | JSON Schema (2020-12) for Terms, Charge, Event, a record and a manifest. |
| [`docs/flows.md`](docs/flows.md) | Four flows with sequence diagrams: one job, a weekly job, a disputed job, pay per request. |
| [`examples/single-job`](examples/single-job) | The records of one job that the client accepts, with real hashes and Ed25519 signatures made from test keys. |
| [`examples/silent-acceptance`](examples/silent-acceptance) | The records of the same job when the client does not answer: the registry registers a `silence` record. |
| [`examples/attested-client`](examples/attested-client) | The records of the same job when the client has no key: the registry is its attester. |
| [`examples/nep413-client`](examples/nep413-client) | The records of the same job when the client signs with a NEAR wallet. |
| [`tools`](tools) | A script that builds the examples, a script that checks them, and the tests of that script. |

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

## Check the examples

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

```bash
.venv/bin/python -m unittest discover -s tools
```

The first script reads the records of each example in the order of the file, which must be the order of the chain of registrations, and applies the rules of the specification, as a registry does. It stops at the first record that breaks a rule and prints `FAIL` with the cause. The second command runs the tests: record sets that the script must accept, and record sets with one error each that it must refuse. It also checks that each hash, key and signature of an example in a text of this repository is a value of the examples.

The script checks these things:

- the JSON profile: no member written two times, no fraction, no `null`, and each document, record and manifest against the schema;
- every hash, every proof of the methods `ed25519`, `attested` and `nep413`, each signature with the marker of its purpose (`osa:document:`, `osa:registration:` or `osa:attestation:`), in the bytes of the method `ed25519` or in the message of the method `nep413`, by the check of the method `ed25519`, which gives one result with each library, and the signers of each document type;
- the object of each role in Terms, and of each attester: the method is `ed25519`, `attested` or `nep413`, the registry and an attester do not have the method `attested`, each key follows the key rule of the method `ed25519`, so it is a point of the curve that has the order of the base point, and the `id` of the registry is 1 to 128 visible ASCII characters when a role or an attester has the method `nep413`;
- the evidence of the proofs of the method `attested`, when the file has it: its hash, and the document, the role and the `id` that it names;
- the registration: the first record names no record, each later record names the registration of the record before it in `previous_hash`, the `hash` of each registration is the value that the script computes again from the document hash, the hash of the list `signatures`, the time and `previous_hash`, the times do not go back, and the proof of the registry covers `osa:registration:` and the registration hash;
- the Terms versions: the chain of `previous_hash`, the members that cannot change, the times in sections 5.1 and 5.9;
- each Charge: its `open` event, its `terms_hash`, the amount, and the limits of its service and of the agreement (`charge_cap`, `period_caps`, `total_cap`) with the counted amounts of section 8.2;
- each `open` event: `scheduled_at` for a service with a schedule, one `open` event for a scheduled unit and for a statement period, one charge at a time in mode `acceptance`;
- each other Event: its author, the document that it points to, its `terms_hash` and the state of the charge;
- the deadlines with the calendar rules of section 2.4, the records of the registry (`silence`, `no_decision`, `late`, `dormant`) and their order, and the end of the agreement;
- the files of each manifest.

The script does not check these things:

- that a `scheduled_at` is an occurrence of the `schedule_rrule`. The script has no library for recurrence rules. It checks only that the moment is in the term of the agreement and not after the registration of the `open` event.
- that a `late` record exists for a scheduled unit that never gets an `open` event. The script cannot list the scheduled units. It does check such a record when the record is there, and it does ask for the record when an `open` event for the unit comes at or after the delivery deadline.
- an Event about a statement in mode `statement`. An `accept`, a `contest` or a `silence` for a statement fails with the words "cannot check", because the specification does not say how an Event names a statement (open issue 5).
- a proof of a method of a layer. The script knows only the methods `ed25519`, `attested` and `nep413`, and it refuses Terms that name a different method.
- that a key of the method `nep413` is a key of the NEAR account that the `id` names. The script does not read the NEAR network, and the method does not ask for that check.
- the duties of an attester in [`methods/attested.md`](methods/attested.md). No check of the records finds a proof that an attester made with no approval of the holder of the role.
- that a file has each record of the agreement. The records do not show the end of the chain, so a file with no last records passes (section 11 of the specification).
- the other points that section 12 of the specification leaves open.

The script uses the time zone database of the computer. It is a check of the examples and of the text. It is not a registry, and a pass does not make a set of records safe for real money.

## Contribute

The draft has open questions, and comments on them are the most useful help now. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

[Apache License 2.0](LICENSE).

Author and editor: Mykola Antokhov.
