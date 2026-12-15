# Changelog

## 0.1, working draft

### 2026-12-15

These changes break the records of 14 December: a record has `document_hash` in place of `hash`, each signature covers a marker, the registration has new members and a new signed message, and a Charge needs `event_hash`.

Records and signatures:

- In a record, the member `hash` has the new name `document_hash`. The member `hash` of the registration keeps its name.
- The signed message has a marker before the 32 bytes of the hash: `osa:document:` for each signature under Terms, a Charge or an Event, and `osa:registration:` for the signature of the registry in a registration. The marker is not written in a record, and it has no version. A signer computes the hash from the document and does not sign a hash that it received. Open issue 2 is closed.
- A layer can describe a signature scheme. A scheme changes only the signed message. The scheme of this specification is the OSA scheme, and it has no name in a record. The optional member `signature_scheme` is adjacent to a signature, in an entry of `signatures` and in the registration. The optional list `signature_schemes` in `parties.client`, `parties.provider`, `dispute.arbiter` and `registry` gives the other schemes that are permitted for that key. The new members are optional, so they break no record.
- A public key in Terms must decode to a point of the curve, and the point must not have small order. The registry refuses Terms that have a key that breaks this rule.

Registration and silence:

- The registrations of an agreement make one chain. The registration has the member `previous_hash`, the registration hash of the record before it in the agreement, and the member `hash`, its own registration hash. The registration hash is SHA-256 of the canonical form of `document_hash`, `previous_hash` and `registered_at`, and the registry signs it. The first record of an agreement has no `previous_hash`. Open issue 3 is closed.
- The chain replaces the member `sequence`, the order number, that an earlier draft of the same day had. A record with `sequence` is not valid.
- Four Event kinds that only the registry issues: `silence`, `no_decision`, `late` and `dormant`. The registry registers such a record when a deadline passes with no answer, and the state changes when the record is registered. `registry` is a value of `issued_by` and a signature role.
- The moment of a deadline is already late: a document is in time only when its `registered_at` is earlier than the deadline.
- Section 2.4 says how to add calendar units: months, a local time that does not exist, a local time that occurs two times. The same rules apply to the schedule.
- Section 11 says that the registry is trusted for time and order, that no rule extends a deadline, and that deadlines depend on the release of the time zone database.

The `open` event:

- Each Charge names an `open` event. `event_hash` is required in a Charge.
- `scheduled_at` moves from the Charge to the `open` event. An `open` event for a service with a schedule names its scheduled unit.
- The `terms_hash` of a Charge is always the `terms_hash` of its `open` event.
- In mode `acceptance`, an `open` event has one charge at a time. In mode `statement`, an `open` event applies to the statement period in which it is registered.
- A `late` record names its unit with `event_hash`, or with `service` and `scheduled_at` for a scheduled unit that has no `open` event. Open issue 4 is closed.

Schema and tools:

- The schema states more rules of the text: the JSON profile inside `extensions`, the largest integer, the pointers of each Event kind, the signers of each document type, the fields of a moment, `schedule_rrule` with no `COUNT` and no `UNTIL`, `term.ends_at` for one statement over the whole term, plain file names in a manifest.
- The specification states the constraints that were only in the schema: strings are not empty, `period_caps` has an entry, the lengths of keys and signatures in base58, plain file names.
- `tools/verify.py` registers the records one by one and applies the rules: versions, limits, states, deadlines, the records of the registry, the end of the agreement. It refuses a member written two times and a number that is not an integer, and bad input gives a `FAIL` line, not a traceback. `README.md` lists what it checks and what it does not check.
- `tools/osa.py` has the point arithmetic for the key rule, with no new dependency. `tools/verify.py` knows only the OSA scheme, and it refuses Terms that permit a different scheme.
- `tools/test_verify.py` has record sets that must pass and record sets that must fail. A workflow builds the examples, runs the check and runs the tests on each pull request.
- A second example, `examples/silent-acceptance`. The four documents of `examples/single-job` did not change; their signatures and their registrations did.
- `docs/flows.md`: the time zone of each flow, the step numbers of flow 3, the `silence` record in each flow with acceptance by silence, the `open` event of each Monday and of each week.

### 2026-12-14

First public draft.

- The specification: value types, records, private content, Terms, Charge, Event, rules, the registry, layers, 17 open issues.
- JSON Schema for Terms, Charge, Event, a record and a manifest.
- Four flows: one job, a weekly job, a disputed job, pay per request with a weekly statement.
- One example with real hashes and signatures, and the scripts that build and check it.
