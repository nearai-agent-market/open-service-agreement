# Changelog

## 0.1, working draft

### 2026-12-17

- The repository moved to `github.com/nearai-agent-market/open-service-agreement`. The old address, `github.com/open-service-agreement/spec`, redirects to the new one.
- The `$id` of the schema has the new address. No other part of the schema changed, and no record changed.

### 2026-12-15

These changes break the records of 14 December: a record has `document_hash` in place of `hash`, each role in Terms has a method, a signature is in a proof and covers a marker, the registration has new members and a new signed message, and a Charge needs `event_hash`.

Records and signatures:

- In a record, the member `hash` has the new name `document_hash`. The member `hash` of the registration keeps its name.
- Each role in Terms has a method. The objects `parties.client`, `parties.provider`, `dispute.arbiter` and `registry` have the members `id` and `method`, and the members that the method defines. A method says how a role makes a proof and how a reader checks it. A role has one method, and a record does not name it. Section 3.2.1 gives the rules of a method, the things that its description must give and the list of the methods. The description of each method is a file in the folder `methods`. A layer can describe a method, under a name that starts with a domain name of the layer. Each part of such a name, between two `/`, starts and ends with a letter or a digit.
- The method `ed25519` is in `methods/ed25519.md`. The object of a role has the member `key` in place of `public_key`. A key and a signature are base58 with no `ed25519:` prefix.
- The method `attested` is in `methods/attested.md`. It is for a role whose holder has no key. The object of the role has the member `attester`: the object of the organisation that makes the proofs of the role, with its `id` and its method. A proof has `evidence_hash` and `attester_proof`. The attester makes its proof for the attestation hash, which covers the document hash, the hash of the evidence and the role. The client, the provider and the arbiter can have this method, each with a different attester. The registry and an attester cannot have it. Open issue 11 is closed.
- The evidence of a proof of the method `attested` is private. Its members are `salt`, `document_hash`, `role`, `id`, `authenticated_by`, `approved_at` and `extensions`. The same file gives the duties of an attester. Open issue 19 is new.
- The method `nep413` is in `methods/nep413.md`. It is for a role that signs with a key of a NEAR account, by the standard NEP-413: a person signs with a NEAR wallet, and a service signs with a library. Each role and an attester can have it. The object of the role has the member `key`, as in the method `ed25519`. A proof has `signature`, and it has `callback_url` when the wallet signed a `callbackUrl`. The key signs a message of NEP-413: the marker of the purpose and the hash in hex, with the 32 bytes of the hash as the nonce, and with the text `osa:` and the `id` of the registry as the recipient. With this method in the Terms, the `id` of the registry is 1 to 128 visible ASCII characters, and a `callback_url` is 1 to 2048 such characters. A proof does not show that the key is a key of a NEAR account. Open issue 20 is new.
- The description of a method says which roles can have the method, and the list of the methods in section 3.2.1 shows this for each method. A registry or a reader does not have to know each method of the specification.
- In a record, each entry of `signatures` and the registration have the member `proof` in place of `signature`. A proof is an object, and the proof of the method `ed25519` has one member, `signature`.
- In the method `ed25519`, the signed message has a marker before the 32 bytes of the hash: `osa:document:` for each proof under Terms, a Charge or an Event, `osa:registration:` for the proof of the registry in a registration, and `osa:attestation:` for the proof of an attester. The marker is not written in a record, and it has no version. A signer computes the hash from the document and does not sign a hash that it received. Open issue 2 is closed.
- A key of the method `ed25519` must decode to a point of the curve, and the point must have the order of the base point. The registry refuses Terms that have a key that breaks this rule.
- The method `ed25519` fixes the check of a signature, because RFC 8032 permits two forms of the check and libraries do not agree about each signature. The point `R` of a signature must have the order of the base point, and the number `S` must be less than that order. The method `nep413` has the same check.
- Methods replace the signature schemes that an earlier draft of the same day had. A record with `signature_scheme` is not valid, and Terms with `signature_schemes` are not valid.
- Open issue 18 is new: methods that use data that is not in the record. Open issues 1 and 15 have new text.

Registration and silence:

- The registrations of an agreement make one chain. The registration has the member `previous_hash`, the registration hash of the record before it in the agreement, and the member `hash`, its own registration hash. The registration hash is SHA-256 of the canonical form of `document_hash`, `previous_hash`, `registered_at` and `signatures_hash`, and the registry makes its proof for it. `signatures_hash` is the hash of the list `signatures` of the record, so the registry signs the proofs that it checked. The first record of an agreement has no `previous_hash`. Open issue 3 is closed.
- The chain replaces the member `sequence`, the order number, that an earlier draft of the same day had. A record with `sequence` is not valid.
- Four Event kinds that only the registry issues: `silence`, `no_decision`, `late` and `dormant`. The registry registers such a record when a deadline passes with no answer, and the state changes when the record is registered. `registry` is a value of `issued_by` and a signature role.
- The moment of a deadline is already late: a document is in time only when its `registered_at` is earlier than the deadline.
- Section 2.4 says how to add calendar units: months, a local time that does not exist, a local time that occurs two times. The same rules apply to the schedule.
- Section 11 says that the registry is trusted for time and order, that no rule extends a deadline, that the records do not show the end of the chain, and that deadlines depend on the release of the time zone database.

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
- `tools/osa.py` has the point arithmetic for the key rule, with no new dependency. `tools/verify.py` knows only the methods `ed25519`, `attested` and `nep413`, and it refuses Terms that name a different method.
- `tools/test_verify.py` has record sets that must pass and record sets that must fail. `tools/test_texts.py` checks that each hash, key and signature of an example in a text is a value of the examples. A workflow builds the examples, runs the check and runs the tests on each pull request.
- A second example, `examples/silent-acceptance`, and a third example, `examples/attested-client`, where the client has no key and the registry is its attester. A fourth example, `examples/nep413-client`, where the client signs with a NEAR wallet. In `examples/single-job`, the Terms have the new objects of the roles, so each document, each hash and each registration is new.
- `docs/flows.md`: the time zone of each flow, the step numbers of flow 3, the `silence` record in each flow with acceptance by silence, the `open` event of each Monday and of each week.

### 2026-12-14

First public draft.

- The specification: value types, records, private content, Terms, Charge, Event, rules, the registry, layers, 17 open issues.
- JSON Schema for Terms, Charge, Event, a record and a manifest.
- Four flows: one job, a weekly job, a disputed job, pay per request with a weekly statement.
- One example with real hashes and signatures, and the scripts that build and check it.
