# OSA: Open Service Agreement

**Specification, version 0.1, working draft of 15 December 2026**

Editor: Mykola Antokhov

> **Status.** This is a working draft. It is not stable. Names, fields and rules can change in a way that breaks documents made under this text. [Section 12](#12-open-issues) lists the points that are still open.

## Contents

1. [Introduction](#1-introduction)
2. [Conventions](#2-conventions)
3. [Records: hash, signatures, registration](#3-records-hash-signatures-registration)
4. [Private content](#4-private-content)
5. [Terms](#5-terms)
6. [Charge](#6-charge)
7. [Event](#7-event)
8. [Rules](#8-rules)
9. [The registry](#9-the-registry)
10. [Layers and extensions](#10-layers-and-extensions)
11. [Security and privacy](#11-security-and-privacy)
12. [Open issues](#12-open-issues)
13. [References](#13-references)
14. [Appendix A. Related work](#appendix-a-related-work)

## 1. Introduction

OSA is an open format for a service agreement between two parties: a **client**, who orders work and pays for it, and a **provider**, who does the work. The provider can be a person, a company or an AI agent.

The format is made for work that is more than one fixed job:

- work that repeats by a schedule, for example one article each Monday;
- work that is paid by the unit, for example 0.40 USDC for each translated message;
- work under money limits, for example no more than 100 USDC a month or 300 USDC in total.

One fixed job is the smallest case of the same format.

An agreement is a set of JSON documents of three types.

| Document | Who signs it | What it says |
|---|---|---|
| **Terms** | the client and the provider | The agreement: the parties, the work, the price, the limits, the deadlines. |
| **Charge** | the provider | A claim for finished work: which service, how many units, how much money, the hash of the result. |
| **Event** | one party, the arbiter or the registry | A statement about the agreement or about a charge: the work starts, a charge is accepted, a charge is contested, a deadline passed with no answer, the agreement ends. |

### 1.1 Principles

- **A document never changes.** A change to the agreement is a new version of the Terms. A decision about a charge is a new Event.
- **No document has a status field.** The state of a charge is computed from the registered documents. The end of the agreement is computed from the registered documents and the clock (8.6).
- **Silence is a record.** When a deadline passes with no answer, the registry registers a record that says so (7.5). The state of a charge changes only when a document is registered.
- **Private content stays outside.** The brief, the delivered work and the reasons in a dispute are not in the documents. A document holds only their hash.
- **The format does not know products.** Data of a product that uses OSA goes into `extensions`.

### 1.2 What OSA does not do

OSA does not move money, hold money, find a provider, negotiate a price or store the delivered work. A product built on OSA does these things. This text calls such a product a **layer** ([section 10](#10-layers-and-extensions)).

OSA is a data format. It is not a template for a legal contract, and it does not say which law applies.

### 1.3 Roles

| Role | What it does |
|---|---|
| **client** | Orders the work, accepts or contests charges, pays. |
| **provider** | Does the work, opens units of work, sends charges. |
| **arbiter** | Decides a contested charge. The Terms name the arbiter. An agreement can have none. |
| **registry** | Checks each document, records the time it accepts the document, links the record to the record before it in the agreement, and signs that. Registers its own record when a deadline passes with no answer (7.5). The Terms name the registry. |

The arbiter and the registry can be the same organisation.

A client, a provider or an arbiter that has no key can have an **attester**: a third party that makes its proofs (3.2.3). The attester is not a role.

## 2. Conventions

### 2.1 Requirement words

The words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY have the meaning given in [BCP 14](#13-references) when they are in capitals.

### 2.2 JSON profile

An OSA document is a JSON object ([RFC 8259](#13-references)) in UTF-8 that follows the I-JSON rules ([RFC 7493](#13-references)). In addition:

1. A number MUST be an integer from 0 to 9007199254740991 (2^53 − 1). Fractions and exponents MUST NOT be used. Money is never a JSON number.
2. The value `null` MUST NOT be used. A member that has no value is absent. An absent member and a `null` member give different hashes, so one rule is necessary.
3. A document MUST NOT have a member that this specification does not define. Other data has two places only: `extensions`, and the object of a role in Terms, where the method of the role defines the members (3.2). A receiver MUST refuse a document that breaks this rule.
4. Member names are in lower case with underscores.
5. A string member that this specification defines MUST have at least one character, unless the text of the member says that it can be empty.

### 2.3 Value types

| Type | JSON | Rule | Example |
|---|---|---|---|
| `moment` | string | RFC 3339 date and time, in UTC with `Z`, whole seconds. | `"2027-01-11T08:06:00Z"` |
| `period` | object | One `unit` and one `count`. See 2.4. | `{"unit": "day", "count": 3}` |
| `amount` | string | A whole number of the smallest unit of the asset, with no leading zero. | `"15000000"` is 15 USDC when `decimals` is 6 |
| `hash` | string | SHA-256, 64 characters of lower-case hex. | `"b1732763…c3decf08"` |
| `uuid` | string | A UUID in lower case, chosen by the author of the document. | `"0f4d2c5e-8a1b-4c7d-9e3f-6b2a1d0c9e8f"` |

A moment has no local offset. The time zone of the agreement (`term.timezone`) does not change how a moment is written. It changes how days, months and schedules are counted.

### 2.4 Periods

A period is `{"unit": …, "count": …}`. The unit is one of `second`, `minute`, `hour`, `day`, `week`, `month`, `year`. The count is an integer of 1 or more. A period has one unit: "1 month and 2 days" cannot be written.

- **Exact units.** `second`, `minute` and `hour` have a fixed length.
- **Calendar units.** `day`, `week`, `month` and `year` are counted on the calendar of `term.timezone`: take the local date and the local time of the start moment in that zone, move the date, keep the local time, and write the result in UTC. One day later is the same local time on the next date, so a day can have 23 or 25 hours when the clock changes. A week is 7 days. A year is 12 months.
- **Months.** To add a count of months, add the count to the month number and keep the day number. When the new month has no such day, use its last day. 31 January plus 1 month is 28 February, or 29 February in a leap year. 29 February plus 1 year is 28 February.
- **One step.** A period is added in one step. 31 January plus 2 months is 31 March. It is not 28 February plus 1 month.
- **A local time that does not exist.** When the clock goes forward, some local times do not exist on that date. Such a local time is read with the UTC offset that was in use before the change. In `Europe/Kyiv` the clock goes from 03:00 to 04:00 on 28 March 2027. A deadline that falls on 03:30 of that date is 04:30 local time, which is 01:30 UTC.
- **A local time that occurs two times.** When the clock goes back, some local times occur two times on that date. Such a local time is the first of the two. In `Europe/Kyiv` the clock goes from 04:00 back to 03:00 on 31 October 2027. A deadline that falls on 03:30 of that date is the first 03:30, which is 00:30 UTC.

The last two rules are the rules of iCalendar for a local time ([RFC 5545](#13-references), section 3.3.5). They apply to every period and to the schedule (5.4.1).

A period is used in two ways.

- **A length that starts at an event.** Examples: `delivery_period`, `acceptance_period`, `notice_period`. The deadline is the start moment plus the period. The moment of the deadline is already late (8.3).
- **A repeating period.** Examples: `statement_period` and the period of a period cap. Window *n* starts at `term.starts_at` plus *n* periods and ends where window *n* + 1 starts. Each start is counted from `term.starts_at`, not from the window before it. With a start on 31 January and a period of 1 month, the windows start on 31 January, 28 February, 31 March. A window contains its start and does not contain its end.

RFC 7493 recommends ISO 8601 durations such as `P1M`. OSA does not follow that recommendation. A unit and a count are the form that billing systems use, they cannot mix units, and `P1M` (a month) is easy to confuse with `PT1M` (a minute).

## 3. Records: hash, signatures, registration

A document with its hash, its signatures and its registration is a **record**.

```json
{
  "document": { "spec": "osa", "spec_version": "0.1", "type": "charge", "…": "…" },
  "document_hash": "13a00420e83545aa23d374b1111f340e18b0bb0520abb26572ff5f45fb29e780",
  "signatures": [
    { "role": "provider", "proof": { "signature": "4SQPTC1D…" } }
  ],
  "registration": {
    "hash": "70fec50a3faaeb14215c72851586e3ca99715652c6419119d78153a1bae0b86d",
    "previous_hash": "37789485980dd373c5d99bd2058966cbf591ab3152338683f8013c32cab36faf",
    "registered_at": "2027-01-12T13:40:05Z",
    "proof": { "signature": "VhSsdq2H…" }
  }
}
```

The hash, the signatures and the registration are not inside the document. The document is the signed part and it never changes.

The encodings in 3.1 to 3.3 are provisional. See [open issue 1](#12-open-issues).

### 3.1 Hash

The hash of a document is SHA-256 over the canonical form of the document. The canonical form is the JSON Canonicalization Scheme ([RFC 8785](#13-references)). The hash is written in lower-case hex. A record has the hash of its document in the member `document_hash`.

A document names another document by its hash: `terms_hash`, `charge_hash`, `event_hash`, and `previous_hash` in Terms.

### 3.2 Signatures

A role **signs** a document when a **proof** of the role is made for the document hash. A proof is a JSON object. The **method** of the role says who makes a proof, which members a proof has and how a reader checks it (3.2.1). This specification describes two methods. With the method `ed25519` (3.2.2), the role has a key in the Terms, and the holder of the role makes a proof with an Ed25519 signature of that key. With the method `attested` (3.2.3), the holder of the role has no key, and a third party, the attester, makes the proofs of the role.

| Document | Roles that MUST sign it |
|---|---|
| Terms | `client` and `provider` |
| Charge | `provider` |
| Event | the role in `issued_by` |

The list `signatures` of a record has one entry for each of these roles, and no other entry. An entry has these members:

| Member | Type | Required | Meaning |
|---|---|---|---|
| `role` | string | yes | `client`, `provider`, `arbiter` or `registry`. |
| `proof` | object | yes | The proof of that role for the document hash. The method of the role defines its members. |

**The object of a role.** In the Terms, each role has one object: `parties.client`, `parties.provider`, `dispute.arbiter` or `registry`. The object has these members:

| Member | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | A name for the holder of the role. The method says what the name means. |
| `method` | string | yes | The name of the method of the role. |
| other members | | | The members that the method defines. With the method `ed25519`, that is the member `key`. With the method `attested`, that is the member `attester`. |

The object of a role MUST NOT have a member that its method does not define. A proof MUST NOT have a member that the method of its role does not define.

**The method of a role.** The method of a role comes from the Terms. For Terms it is in the document itself. For a Charge or an Event it is in the Terms version that `terms_hash` names. A role has one method, and a record does not name a method.

**The signer computes the hash.** A role that signs MUST compute the hash from the document and MUST NOT sign a hash that it received. A registry or a product that asks a role to sign MUST send the document. For a role that has the method `attested`, the attester computes the hash (3.2.3).

**The result of a check.** The check of a proof gives "valid" or "not valid". A reader that does not know the method of a role cannot check a proof of that role. The result is then "cannot check". It is not "not valid". The result is also "cannot check" when the method uses data that is not in the record and the reader does not have that data.

**The registry.** The registry MUST refuse Terms when it cannot check the method of a role or of an attester. It MUST refuse Terms when the object of a role breaks a rule of its method. It MUST refuse a document that has a proof that is not valid.

**Before a party signs.** A party SHOULD NOT sign Terms when it cannot check the method of the registry, because the registry makes a proof for each record of the agreement. The methods of the other roles are in the Terms. Thus a party knows, before it signs, how each role signs and whom a reader trusts for its proofs (3.2.1).

**No change in an agreement.** `parties` and `registry` are the same in each version (5.9). Thus the methods of the client, the provider and the registry do not change in an agreement, and the attester of a party (3.2.3) does not change. The arbiter can change with a new Terms version, and its method can change with it.

#### 3.2.1 Methods

A method says who makes a proof of a role, which members the proof has and how a reader checks it. This specification describes the methods `ed25519` (3.2.2) and `attested` (3.2.3). A layer ([section 10](#10-layers-and-extensions)) can describe a different method.

The attester of a role (3.2.3) has a method also. The text of this section about the object of a role and about its proofs applies to the object of an attester and to its proofs.

**The name.** A method has a name of 1 to 64 characters. The characters are the lower-case letters `a` to `z`, the digits, `.`, `-`, `_` and `/`. A name with no `/` is a name of this specification. This version has two such names, `ed25519` and `attested`, and the schema refuses each other name with no `/`. The name of a method of a layer is a domain name that the layer controls, then `/`, then a name that the layer selects, for example `example.com/wallet`. Thus two layers do not give the same name to two different methods.

**The purpose of a proof.** A proof is for one hash and one purpose.

| Purpose | Whose proof | Hash |
|---|---|---|
| `document` | a role that signs Terms, a Charge or an Event | the document hash (3.1) |
| `registration` | the registry, when it registers a document | the registration hash (3.3) |
| `attestation` | the attester of a role that has the method `attested` | the attestation hash (3.2.3) |

A record of the registry (7.5) is an Event. The proof of the registry as the author of that Event has the purpose `document`. The proof of the registry in the registration of that Event has the purpose `registration`.

A method has each of the three purposes, unless its description says that it does not have a purpose. The registry MUST have a method that has the purpose `registration`. An attester MUST have a method that has the purpose `attestation`.

**The description of a method.** The description of a method MUST give these things:

1. **The name** of the method.
2. **The members in Terms.** The members that the object of a role has in addition to `id` and `method`, the encoding of each value, and what the `id` means.
3. **The proof.** The members of a proof and the encoding of each value.
4. **The check.** How a reader checks a proof for a hash and a purpose, and each purpose that the method does not have. When a key signs bytes, the description gives those bytes for each purpose.
5. **The values that the check refuses.** Each value in Terms or in a proof that the check does not accept, for example a weak key.
6. **The data that is not in the record.** The data that the check uses in addition to the record, or the statement that it uses none.
7. **Trust.** Whom a reader trusts when it accepts a proof: no one, the registry, or a party that the description names.
8. **Test records.** At least one set of records that the check accepts and one set that it refuses.

**The rules of a method.** A method MUST follow these rules:

1. **One hash and one purpose.** A proof for one hash and one purpose MUST NOT be valid for a different hash or for a different purpose.
2. **The same result for each reader.** Two readers that know the method MUST get the same result from the same record and from the same data that the record names. The description says which values the check refuses, so that two libraries do not give two results.
3. **The same result at each time.** The result of a check MUST NOT change with time. When the check uses data that is not in the record, the record MUST name that data in such a way that the data cannot change, for example a block of a chain by its number and its hash. A check MUST NOT use data that can change, for example the content at a URL or the keys that an account has at the time of the check. See [open issue 18](#12-open-issues).
4. **Different bytes.** When a key signs bytes in a method of a layer, those bytes MUST NOT be equal to bytes that a key signs in the method `ed25519`.
5. **No change to the result.** A change to the description of a method MUST NOT change the result of a check. A method that needs such a change gets a new name.

The members of a method in Terms and the members of a proof follow the JSON profile in 2.2.

#### 3.2.2 The method `ed25519`

In the method `ed25519`, a role has an Ed25519 key ([RFC 8032](#13-references)), and a proof is a signature of that key. The parts of this section are in the order of the description in 3.2.1.

**The members in Terms.** In addition to `id` and `method`, the object of the role has the member `key` and no other member.

| Member | Type | Required | Meaning |
|---|---|---|---|
| `key` | string | yes | The public key of the role: the 32 bytes of the key in base58, which is 32 to 44 characters. |

The `id` is a name for people. No check of this specification uses it.

**The proof.** A proof has the member `signature` and no other member.

| Member | Type | Required | Meaning |
|---|---|---|---|
| `signature` | string | yes | The 64 bytes of the signature in base58, which is 64 to 88 characters. |

Base58 uses the alphabet `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`.

**The signed message.** The signed message is the ASCII bytes of a marker and then the 32 bytes of the hash. No byte is between the marker and the hash, and no byte is after the hash.

| Purpose | Marker | Hash | Length of the signed message |
|---|---|---|---|
| `document` | `osa:document:` | the document hash (3.1) | 13 + 32 = 45 bytes |
| `registration` | `osa:registration:` | the registration hash (3.3) | 17 + 32 = 49 bytes |
| `attestation` | `osa:attestation:` | the attestation hash (3.2.3) | 16 + 32 = 48 bytes |

1. The marker is not written in a record. A hash in a record is the bare hash.
2. The marker is added only when a signature is made and when a signature is checked.
3. A marker has no version.

[Section 11](#11-security-and-privacy) gives the cause of the marker.

**The check.** A proof is valid when its `signature` is an Ed25519 signature of the signed message that is valid for the `key` of the role.

Example, with the Charge of [`examples/single-job`](../examples/single-job). Its document hash is `13a00420e83545aa23d374b1111f340e18b0bb0520abb26572ff5f45fb29e780`. The provider signs these 45 bytes, written here in hex:

```text
6f73613a646f63756d656e743a13a00420e83545aa23d374b1111f340e18b0bb0520abb26572ff5f45fb29e780
```

The first 13 bytes are the text `osa:document:`, and the other 32 bytes are the document hash. The registration hash of the same record is `70fec50a3faaeb14215c72851586e3ca99715652c6419119d78153a1bae0b86d`. The registry signs these 49 bytes:

```text
6f73613a726567697374726174696f6e3a70fec50a3faaeb14215c72851586e3ca99715652c6419119d78153a1bae0b86d
```

The first 17 bytes are the text `osa:registration:`.

**The key rule.** A key MUST decode to a point of the curve by the rules of [RFC 8032](#13-references), section 5.1.3. The point MUST NOT have small order. A point has small order when 8 times the point is the neutral element of the curve.

To check a key, decode its 32 bytes to a point. When the decoding fails, the key breaks the rule. Then double the point three times. The result is 8 times the point. When the result is the neutral element, which is the point with `x` = 0 and `y` = 1, the key breaks the rule. For example, the byte `01` and then 31 bytes `00` are the neutral element itself, so a key with these bytes breaks the rule.

The registry MUST refuse Terms that have a key that breaks the rule. A reader that checks the records refuses such Terms also. [Section 11](#11-security-and-privacy) gives the cause.

**The data that is not in the record.** The check uses none.

**Trust.** A reader trusts no one. Only a holder of the private key can make a proof that is valid.

**Test records.** The records of [`examples/single-job`](../examples/single-job) and [`examples/silent-acceptance`](../examples/silent-acceptance) are records that the check accepts. [`tools/test_verify.py`](../tools/test_verify.py) has records that it refuses.

#### 3.2.3 The method `attested`

The method `attested` is for a role whose holder has no key, for example a person who signs in to a product with a password. A third party, the **attester**, makes the proofs of the role. In each proof, the attester states that the holder of the role approved the document. The parts of this section are in the order of the description in 3.2.1.

**The members in Terms.** In addition to `id` and `method`, the object of the role has the member `attester` and no other member.

| Member | Type | Required | Meaning |
|---|---|---|---|
| `attester` | object | yes | The attester of the role. The object has an `id`, a `method` and the members of that method, as the object of a role has (3.2). |

The `id` of the role is the name by which the attester knows the holder of the role, for example the name of an account. This draft does not fix its format.

Example, from the Terms of [`examples/attested-client`](../examples/attested-client): a client with no key. The attester is the registry, so the object `attester` is equal to the object `registry` of the same Terms.

```json
{
  "id": "registry.example/users/alice",
  "method": "attested",
  "attester": {
    "id": "registry.example",
    "method": "ed25519",
    "key": "61sJfw9ZVpu6Kt1CEeEZP8zdztQ1sor5qw66fcX4btFf"
  }
}
```

**The roles.** The method has only the purpose `document`. Thus:

1. The client, the provider and the arbiter can have this method. Each of them can have a different attester.
2. The registry MUST NOT have this method.
3. An attester MUST NOT have this method. An attester has no attester of its own.

An attester can be the registry. It can also be an organisation that has no role in the agreement.

**The proof.** A proof has these members and no other member.

| Member | Type | Required | Meaning |
|---|---|---|---|
| `evidence_hash` | hash | yes | The hash of the evidence of this proof. See "The evidence" in this section. |
| `attester_proof` | object | yes | The proof of the attester for the attestation hash, with the purpose `attestation`. The method of the attester defines its members. |

**The attestation hash.** The attestation hash is SHA-256 over the canonical form (3.1) of an object with these members and no other member. It is written in lower-case hex.

| Member | Value |
|---|---|
| `document_hash` | The hash of the document that the role signs. |
| `evidence_hash` | The `evidence_hash` of the proof. |
| `role` | The role of the entry: `client`, `provider` or `arbiter`. |

The role is in this object because one attester can make the proofs of two roles for one document, for example the proofs of the client and of the provider for the same Terms.

**The check.** A proof is valid when its `attester_proof` is a valid proof of the attester for the attestation hash, with the purpose `attestation`, by the method of the attester. The reader computes the attestation hash from the `document_hash` of the record, the `evidence_hash` of the proof and the `role` of the entry. The check does not use the evidence. The result is "cannot check" when the reader cannot check the method of the attester.

Example, with the `accept` event of [`examples/attested-client`](../examples/attested-client). The document hash is `4461ec88f31429ea440ca1c7afcafc4bbdb1c8bc5489536761720ab051d769ab`. The attestation hash is SHA-256 of this text:

```text
{"document_hash":"4461ec88f31429ea440ca1c7afcafc4bbdb1c8bc5489536761720ab051d769ab","evidence_hash":"28fe3cde8338d41d64b2ab6e94284874417b2ac4a8396f2575ea35c88529080b","role":"client"}
```

The result is `a34b69a9fcbe855ed3295140bbf52dc80710abb77c30ec0a56f60921ab1a4e97`. The attester has the method `ed25519`, so it signs these 48 bytes, written here in hex:

```text
6f73613a6174746573746174696f6e3aa34b69a9fcbe855ed3295140bbf52dc80710abb77c30ec0a56f60921ab1a4e97
```

The first 16 bytes are the text `osa:attestation:`. The entry of the client in the list `signatures` of the record is:

```json
{
  "role": "client",
  "proof": {
    "evidence_hash": "28fe3cde8338d41d64b2ab6e94284874417b2ac4a8396f2575ea35c88529080b",
    "attester_proof": {
      "signature": "5dUPtEqhq4arBvHAAFibEXkspkKFHLcEpwqfHN9NzqKMXg6Pi2CJxRRPeMgsqCRib193iAv9Qx74etjf7yX76QXU"
    }
  }
}
```

**The values that the check refuses.** The registry MUST refuse Terms when one of these is true:

1. The registry has the method `attested`, or an attester has it.
2. The object `attester` breaks a rule of the method of the attester. With the method `ed25519`, that rule is the key rule (3.2.2).
3. The registry cannot check the method of an attester (3.2).

A reader that checks the records refuses Terms for the causes 1 and 2 also.

A registry can accept only some attesters. It MAY refuse Terms that name an attester that it does not accept.

**The evidence.** The evidence is the record that the attester made when the holder of the role approved the document. It is a JSON object with these members and no other member:

| Member | Type | Required | Meaning |
|---|---|---|---|
| `salt` | string | yes | At least 32 characters of lower-case hex from a random source. Without it, the evidence could be guessed from its hash. |
| `document_hash` | hash | yes | The hash of the document that the holder approved. |
| `role` | string | yes | The role: `client`, `provider` or `arbiter`. |
| `id` | string | yes | The `id` of the role in the Terms. |
| `authenticated_by` | list | yes | How the attester identified the holder of the role: one string for each check that the holder passed, for example `password`, `email_code`, `passkey` or `api_token`. The list has at least one string, and it has no string two times. This draft does not fix the strings. |
| `approved_at` | moment | yes | The time on the clock of the attester when the holder approved the document. It is the word of the attester, and it starts no deadline. |
| `extensions` | object | yes | Data of a layer, for example the network address of the holder. An empty object when there is none. |

The hash of the evidence is SHA-256 over its canonical form, as for a document. The evidence follows the JSON profile in 2.2. The evidence is private: it is not in a record, and a proof has only its hash. The registration hash covers the proof (3.3), so the attester cannot change the evidence after the registration.

Example: the evidence of the proof above.

```json
{
  "salt": "95731ccc88bc51d9e0b13a6a7bc755b7",
  "document_hash": "4461ec88f31429ea440ca1c7afcafc4bbdb1c8bc5489536761720ab051d769ab",
  "role": "client",
  "id": "registry.example/users/alice",
  "authenticated_by": ["password", "email_code"],
  "approved_at": "2027-01-13T07:15:00Z",
  "extensions": {}
}
```

**The duties of the attester.** A reader cannot check these duties from the records.

1. The attester MUST identify the holder of the role, and it MUST make a proof only after the holder approved the document. Before the approval, the attester MUST give the document to the holder, so that the holder knows what it approves. How the holder approves, for example with a button in a product or with a request from a program, is the business of a layer.
2. The attester MUST compute the document hash from the document (3.2).
3. The attester MUST make the evidence before it makes its proof, and it MUST keep the evidence. This draft does not say for how long.
4. The attester MUST give the evidence of a proof to the holder of the role when the holder asks for it. A layer says who else gets the evidence, for example the arbiter in a dispute.
5. The attester SHOULD send to the holder a copy of each registered record that has a proof of the role, for example by email. The holder then knows each document that has a proof in its name, and it has a copy that the attester cannot change.

A person who gets the evidence MUST check it before they rely on it. Its hash is the `evidence_hash` of the proof. Its `document_hash` is that of the record, its `role` is that of the entry, and its `id` is the `id` of the role in the Terms.

**The data that is not in the record.** The check uses none.

**Trust.** A reader trusts the attester. The attester can make a valid proof for a document that the holder of the role did not approve, and no check of the records finds that. A valid proof says two things only: the attester states that the holder approved the document, and the attester fixed its evidence before the registration. When the attester has the method `ed25519`, the reader trusts no one else for the proof. [Section 11](#11-security-and-privacy) says more.

**Test records.** The records of [`examples/attested-client`](../examples/attested-client) are records that the check accepts. [`tools/test_verify.py`](../tools/test_verify.py) has records that it refuses.

### 3.3 Registration

A document takes effect when the registry named in the Terms registers it.

To register a document, the registry:

1. checks the document against this specification ([section 9](#9-the-registry));
2. sets `registered_at` to the current time of its own clock;
3. sets `previous_hash` to the registration hash of the last record of the agreement. The first record of an agreement has no record before it, and its registration has no `previous_hash`;
4. computes the registration hash and writes it in `hash`;
5. makes its proof for the registration hash, with the purpose `registration`, by the method of the registry in the Terms (3.2). With the method `ed25519`, the signed message is the ASCII bytes of `osa:registration:` and then the 32 bytes of the registration hash, and the key is `registry.key` in the Terms (3.2.2).

| Member | Type | Required | Meaning |
|---|---|---|---|
| `hash` | hash | yes | The registration hash. |
| `previous_hash` | hash | each record but the first | The registration hash of the record before this one in the same agreement. |
| `registered_at` | moment | yes | The time on the clock of the registry when it registered the document. |
| `proof` | object | yes | The proof of the registry for the registration hash, with the purpose `registration`. The method of the registry in the Terms defines its members (3.2). |

**The registration hash.** The registration hash is SHA-256 over the canonical form (3.1) of an object with these members and no other member. It is written in lower-case hex.

| Member | Value |
|---|---|
| `document_hash` | The `document_hash` of the record (3.1). |
| `previous_hash` | The `previous_hash` of the registration. This member is absent when the registration has none. |
| `registered_at` | The `registered_at` of the registration. |
| `signatures_hash` | The hash of the list `signatures` of the record: SHA-256 over the canonical form (3.1) of the list, in lower-case hex. The list is hashed with its entries in the order that they have in the record. |

The members `hash` and `proof` of the registration are not in this object. The value of `signatures_hash` is not written in a record: a reader computes it from the list `signatures`.

**The signatures are in the registration hash.** The registry thus signs the exact proofs that it checked. A change to a proof of a registered record, a new entry, a removed entry or a different order of the entries gives a different `signatures_hash`, and the registration hash is then different. This is necessary for a method whose proof has more than a signature, for example the hash of the evidence in the method `attested` (3.2.3): no one can put a different proof in the place of the proof that the registry checked.

Example, with the first two records of [`examples/single-job`](../examples/single-job). The first record is Terms version 1. Its list `signatures` has the proof of the client and then the proof of the provider. The canonical form of the list is this text:

```text
[{"proof":{"signature":"481eJpQfc33ykzjTnhpkNHDFcEPKEHdtK7a1CP2aa4196hrJnUJhmLyPLgHcQ1RfdK4Suzcjs4Pr5FCgzLNzWm6x"},"role":"client"},{"proof":{"signature":"5CZk4Ko8udB5oMNyWDUuRqmPAM3SJAFXzP7KkpBsaxFy8LjCnZfwuNzRLij9tHAE4C2ayaZ1Sg4YK9xAe7U1cpmX"},"role":"provider"}]
```

Its SHA-256 is `bef0dd276443ec2c6987e9241c9d68508a54d71c2df4a00c8ddb2f0d307c28e7`. No record is before the first record, so the registry hashes this text:

```text
{"document_hash":"b1732763c54bc7430e40359d26809054647782098926d5ab159663c7c3decf08","registered_at":"2027-01-11T07:50:03Z","signatures_hash":"bef0dd276443ec2c6987e9241c9d68508a54d71c2df4a00c8ddb2f0d307c28e7"}
```

The result is `f077510ff5619b8954a7e7dc859870a1bf5fb1c06bbfc145d538eaae42c0d96b`. It is the `hash` of the first registration. The second record is the `open` event. Its `previous_hash` is the `hash` of the first registration, and the hash of its list `signatures` is `148e7276d89a732c51052c3b19e4197ccd9cc58ec53d38951bcad59c75c0d73a`. The registry hashes this text:

```text
{"document_hash":"3748e5cf90075a8bd38647df490c968b676e06673621ebdaad0917646c0045aa","previous_hash":"f077510ff5619b8954a7e7dc859870a1bf5fb1c06bbfc145d538eaae42c0d96b","registered_at":"2027-01-11T08:06:01Z","signatures_hash":"148e7276d89a732c51052c3b19e4197ccd9cc58ec53d38951bcad59c75c0d73a"}
```

The result is `37789485980dd373c5d99bd2058966cbf591ab3152338683f8013c32cab36faf`. The third record names this value in its `previous_hash`.

**The chain.** The registrations of an agreement make one chain:

1. The first record of an agreement is Terms version 1. Its registration has no `previous_hash`.
2. The registration of each later record, of any type, has a `previous_hash`. It names exactly one record: the record that was the last record of the agreement when the registry registered this one.
3. One record at most names a given record. The chain has no branch.
4. The `registered_at` of a record MUST NOT be earlier than the `registered_at` of the record that it names. Two records can have the same `registered_at`. The chain gives their order.

The order of the records of an agreement is the order of this chain, from the first record. Where this text says that a document is registered before or after a different document, it means the order of the chain.

A registration hash is computed from the registration hash before it. Thus it depends on all the earlier records of the agreement. A change to a record, to its document or to its proofs, changes the registration hash of that record and of every later record.

The member `hash` lets a person follow the chain by eye: the `previous_hash` of a registration is the `hash` of the registration before it. A reader that checks the records MUST compute each registration hash again and MUST refuse a registration whose `hash` is different.

The registration names the record before it. The document does not, because the author does not know the last record of the agreement when it signs. A document names another document only by its hash (3.1). The `previous_hash` of a registration is not the `previous_hash` of Terms (5.1): the first names a registration, and the second names a version of the Terms.

**Proof against the registry.** Two registrations of one agreement that have valid proofs of the registry, different registration hashes and the same `previous_hash` are proof that the registry broke rule 3. Two registrations of one agreement that have valid proofs of the registry, different registration hashes and no `previous_hash` are the same proof: the agreement then has two first records.

**A deadline that a document starts counts from the registration time of that document.** The member `issued_at` in a Charge or an Event is the word of its author. It gives information and it starts no deadline. The other deadlines start at a moment that the Terms give, such as a scheduled moment or the end of a statement period (8.3).

### 3.4 Repeats

The author of a Charge chooses its `charge_id`. The author of an Event chooses its `event_id`.

- A document with an id that is already registered and with the same hash is a repeat. The registry returns the existing record and registers nothing.
- A document with an id that is already registered and with a different hash MUST be refused.

For Terms the same rule applies to the pair `agreement_id` and `version`.

## 4. Private content

Three members name private content by its hash.

| Member | In | Content |
|---|---|---|
| `brief_hash` | Terms | The brief: what the client orders. |
| `delivery_hash` | Charge | The delivery: the result of the work. |
| `body_hash` | Event | The body: reasons, files that support them, or a message. |

The content is described by a **manifest**, a JSON object:

| Member | Type | Required | Meaning |
|---|---|---|---|
| `salt` | string | yes | At least 32 characters of lower-case hex from a random source. Without it, a short text could be guessed from the hash. |
| `title` | string | no | A short name. Used in a brief. |
| `text` | string | yes | The text of the brief, the delivery or the body. It can be empty when the files hold everything. |
| `files` | list | yes | The files. The list can be empty. |
| `files[].name` | string | yes | The name of the file. A plain name with no path: it MUST NOT have `/` or `\`, and it MUST NOT be `.` or `..`. |
| `files[].media_type` | string | yes | The media type, for example `text/markdown`. |
| `files[].size` | number | yes | The size in bytes. |
| `files[].hash` | hash | yes | SHA-256 over the bytes of the file. |

The hash of a manifest is SHA-256 over its canonical form, as for a document. A manifest follows the JSON profile in 2.2.

Rules:

- The manifest and its files go between the parties outside the signed documents. How they are sent and where they are stored is the business of a layer.
- A party MUST compute `brief_hash` from the manifest that it holds before it signs the Terms.
- A party that receives a manifest or a file MUST check it against the hash before it relies on it.
- The registry does not need the manifests. It can register every document with the hashes only.
- In a dispute, a party gives the manifests and the files to the arbiter, and the arbiter checks them against the hashes in the registered documents.

The evidence of the method `attested` (3.2.3) is private content also. A proof names it by its hash. It is not a manifest: it has members of its own.

## 5. Terms

The Terms are the agreement. The client and the provider sign the same document.

### 5.1 Members

| Member | Type | Required | Meaning |
|---|---|---|---|
| `spec` | string | yes | Always `"osa"`. |
| `spec_version` | string | yes | Always `"0.1"` for this text. |
| `type` | string | yes | Always `"terms"`. |
| `agreement_id` | uuid | yes | The id of the agreement. It is the same in every document of the agreement. |
| `version` | number | yes | Starts at 1. A change to the agreement is a new version (5.9). |
| `previous_hash` | hash | version 2 and later | The hash of the version before this one. Absent in version 1. |
| `offer_expires_at` | moment | yes | The registry MUST NOT register this version after this moment. |
| `effective_at` | moment | yes | The moment this version takes effect. In version 1 it MUST equal `term.starts_at`. |
| `parties` | object | yes | The two parties (5.2). |
| `brief_hash` | hash | yes | The hash of the brief manifest (section 4). |
| `asset` | object | yes | What the amounts are counted in (5.3). |
| `rates` | list | yes | One entry for each kind of work (5.4). At least one. |
| `limits` | object | yes | The money limits of the agreement (5.5). |
| `term` | object | yes | The time frame (5.6). |
| `dispute` | object | no | How a contested charge is decided (5.7). Absent means that the agreement has no arbiter. |
| `registry` | object | yes | Who registers the documents of this agreement (5.8). |
| `extensions` | object | yes | Data of a layer (section 10). An empty object when there is none. |

A Terms version MUST be registered at or before its `effective_at`.

### 5.2 `parties`

| Member | Type | Required | Meaning |
|---|---|---|---|
| `parties.client` | object | yes | The party that orders the work and pays. |
| `parties.provider` | object | yes | The party that does the work. |
| `….id` | string | yes | A name for the party. The method of the party says what the name means (3.2). With the methods `ed25519` and `attested`, this draft does not fix its format. |
| `….method` | string | yes | The name of the method of the party (3.2.1). |
| `….key` | string | with the method `ed25519` | The public key that checks the proofs of the party (3.2.2). A different method has its own members in the place of this one. |
| `….attester` | object | with the method `attested` | The attester of the party: the third party that makes the proofs of a party that has no key (3.2.3). |

### 5.3 `asset`

| Member | Type | Required | Meaning |
|---|---|---|---|
| `asset.id` | string | yes | What the amounts are counted in, for example `USDC`. This draft does not fix its format. |
| `asset.decimals` | number | yes | How many decimal places the smallest unit has. With 6, the amount `"15000000"` is 15. |

An agreement has one asset. Every amount in every document of the agreement is in that asset.

### 5.4 `rates`

Each entry is one kind of work, called a **service**.

| Member | Type | Required | Meaning |
|---|---|---|---|
| `service` | string | yes | The name of the service. It MUST be unique in the Terms. Charges and events use it to name the service. |
| `unit` | string | yes | What is counted and priced: `article`, `word`, `request`. A label for people. |
| `fixed_price` | amount | one of the two | The price of one unit. |
| `max_price` | amount | one of the two | The highest price of one unit, when the price is known only after the work. |
| `schedule_rrule` | string | no | A schedule for repeating work (5.4.1). |
| `delivery_period` | period | no | The time to deliver one unit (8.3). Absent means that a unit has no delivery deadline. |
| `limits` | object | no | Money limits for this service only. The same shape as the agreement limits (5.5). |
| `settle` | object | yes | How the client accepts the charges of this service (5.4.2). |

An entry MUST have exactly one of `fixed_price` and `max_price`.

#### 5.4.1 Schedule

`schedule_rrule` is a recurrence rule of iCalendar ([RFC 5545](#13-references), the value of `RRULE`), for example `FREQ=WEEKLY;BYDAY=MO` for each Monday or `FREQ=MONTHLY;BYMONTHDAY=1` for the first day of each month.

- The rule starts at `term.starts_at` and is computed on the calendar of `term.timezone`. The rules of 2.4 apply to a local time that does not exist or that occurs two times.
- The rule MUST NOT have the parts `COUNT` and `UNTIL`. The term of the agreement limits the schedule.
- Each occurrence at or after `term.starts_at` and before `term.ends_at` is one **scheduled unit** of work. Its name is the moment of the occurrence, written in UTC.

The provider starts a scheduled unit with an `open` event that names the unit in `scheduled_at` (7.4).

A service with no `schedule_rrule` has no scheduled units. The provider starts each unit of work with an `open` event.

#### 5.4.2 `settle`

| Member | Type | Required | Meaning |
|---|---|---|---|
| `mode` | string | yes | `acceptance`: the client answers each charge. `statement`: the client answers all charges of a period at one time. |
| `acceptance_period` | period | yes | The time that the client has to answer. |
| `statement_period` | period | no | Only with mode `statement`: the length of one statement period. |
| `on_silence` | string | yes | `accept` or `reject`: what happens when the client does not answer in time. |

In mode `statement`, the statement periods are repeating periods counted from `term.starts_at` (2.4). A **statement** is all charges of the service that were registered in one statement period. A statement is computed. It is not a document and nobody signs it. One `open` event applies to one statement period, and each charge of that period names it (7.4).

When `statement_period` is absent in mode `statement`, there is one statement and it closes at `term.ends_at`. The Terms MUST then have `term.ends_at`.

### 5.5 `limits`

| Member | Type | Required | Meaning |
|---|---|---|---|
| `total_cap` | amount | no | The most money for the whole agreement. |
| `charge_cap` | amount | no | The most money for one charge. |
| `period_caps` | list | no | The most money for each repeating period. When the member is present, it has at least one entry. |
| `period_caps[].period` | period | yes | The length of the period, counted from `term.starts_at` (2.4). |
| `period_caps[].amount` | amount | yes | The most money for one such period. |

The same block is used at two levels.

- **The agreement:** `limits`. It MUST have `total_cap` or `period_caps`, so that the client always knows the most it can pay.
- **One service:** `rates[].limits`. Every member is optional.

A charge MUST pass the limits of its service and the limits of the agreement (8.2). The caps of the services can add up to more than the cap of the agreement.

### 5.6 `term`

| Member | Type | Required | Meaning |
|---|---|---|---|
| `starts_at` | moment | yes | The start of the agreement. Schedules and repeating periods are counted from it. |
| `ends_at` | moment | no | The end of the agreement. Absent means that the agreement has no end date. |
| `timezone` | string | yes | A name from the IANA time zone database, for example `Europe/Kyiv` or `UTC`. Days, weeks, months, years and schedules are counted in this zone. |
| `notice_period` | period | yes | The notice before a party ends the agreement (8.6). |
| `dormancy_period` | period | yes | The agreement ends by itself after this long with no registered charge (8.6). |

### 5.7 `dispute`

| Member | Type | Required | Meaning |
|---|---|---|---|
| `arbiter` | object | yes | Who decides a contested charge: `id`, `method` and the members of the method, as for a party (5.2). It can be the registry. |
| `rules_hash` | hash | no | SHA-256 over the bytes of the document with the dispute rules. |
| `response_period` | period | yes | The time for the other party to answer a contest. |
| `decision_period` | period | yes | The time for the arbiter to decide, counted from the end of the response period. |
| `on_no_decision` | string | yes | `accept` or `reject`: what happens to the charge when the arbiter does not decide in time. |

When the Terms have no `dispute` block, a contest by the client is final: the charge is rejected.

### 5.8 `registry`

| Member | Type | Required | Meaning |
|---|---|---|---|
| `registry.id` | string | yes | A name for the registry. The method of the registry says what the name means (3.2). With the method `ed25519`, this draft does not fix its format. |
| `registry.method` | string | yes | The name of the method of the registry (3.2.1). The registry makes the proof of each registration (3.3) and the proof of each record of its own (7.5) by this method. The method MUST NOT be `attested` (3.2.3). |
| `registry.key` | string | with the method `ed25519` | The public key that checks the proofs of the registry (3.2.2). A different method has its own members in the place of this one. |

### 5.9 Versions

A change to the agreement is a new, complete Terms document.

- It has the same `agreement_id`, a `version` that is one more than the version in force, and a `previous_hash` that is the hash of the version in force.
- `agreement_id`, `parties`, `asset` and `registry` MUST be the same in every version.
- It is an offer until both parties have signed the same hash. Then the registry registers it.
- When two offers have the same `version`, the registry registers the first one that has both signatures and refuses the other.
- Its `effective_at` MUST NOT be before `term.starts_at`.

The **version in force** at a moment is the registered version with the latest `effective_at` that is not after that moment.

Work that is in progress stays under the version that it started under:

- A charge is checked in full against the Terms version that its `terms_hash` names: the price, the deadlines, the settle rules and the caps.
- The sums for the caps count the charges of all versions of the agreement.
- Neither party can pick the version of a charge (6.3).

### 5.10 Example

The Terms of a weekly job: one article each Monday for four weeks, 20 USDC an article, no more than 80 USDC in total.

```json
{
  "spec": "osa",
  "spec_version": "0.1",
  "type": "terms",
  "agreement_id": "7d1e4f2a-5b3c-4d6e-8f9a-0b1c2d3e4f5a",
  "version": 1,
  "offer_expires_at": "2027-01-31T09:00:00Z",
  "effective_at": "2027-02-01T09:00:00Z",
  "parties": {
    "client": {
      "id": "registry.example/users/alice",
      "method": "ed25519",
      "key": "Bo1UJCvMCGnoBH9JNubSS8rgR6wyuXe4wkdQZ4B84vTi"
    },
    "provider": {
      "id": "registry.example/agents/writer",
      "method": "ed25519",
      "key": "qV1tDWaekV9JSwjaD9CGTYrmQAiBmhzFRAtvT8jG7dV"
    }
  },
  "brief_hash": "9936d53ee14488da5f9c987cd8534d7022f13e1f6c3a5ca98053dd434722636a",
  "asset": { "id": "USDC", "decimals": 6 },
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
  "limits": { "total_cap": "80000000" },
  "term": {
    "starts_at": "2027-02-01T09:00:00Z",
    "ends_at": "2027-03-01T09:00:00Z",
    "timezone": "UTC",
    "notice_period": { "unit": "day", "count": 7 },
    "dormancy_period": { "unit": "day", "count": 14 }
  },
  "registry": {
    "id": "registry.example",
    "method": "ed25519",
    "key": "61sJfw9ZVpu6Kt1CEeEZP8zdztQ1sor5qw66fcX4btFf"
  },
  "extensions": {}
}
```

The keys in this example are test keys, and the brief is not in this repository. Two complete sets of records with real hashes and signatures are in [`examples/single-job`](../examples/single-job) and [`examples/silent-acceptance`](../examples/silent-acceptance).

## 6. Charge

A Charge is the provider's claim for finished work. The provider sends it after the work, with the hash of the delivery.

### 6.1 Members

| Member | Type | Required | Meaning |
|---|---|---|---|
| `spec` | string | yes | Always `"osa"`. |
| `spec_version` | string | yes | Always `"0.1"`. |
| `type` | string | yes | Always `"charge"`. |
| `agreement_id` | uuid | yes | The id of the agreement. |
| `charge_id` | uuid | yes | The id of the charge, chosen by the provider (3.4). |
| `terms_hash` | hash | yes | The Terms version that the work was done under. It is the `terms_hash` of the `open` event (6.3). |
| `service` | string | yes | One of the services in the `rates` of that version. |
| `quantity` | number | yes | The number of units. A whole number of 1 or more. |
| `amount` | amount | yes | The money that the provider claims (6.2). |
| `event_hash` | hash | yes | The hash of the provider's `open` event that started this work (6.3). |
| `delivery_hash` | hash | yes | The hash of the delivery manifest (section 4). |
| `issued_at` | moment | yes | The time on the provider's clock. It starts no deadline (3.3). |
| `extensions` | object | yes | Data of a layer. |

A Charge has no status, no payment data and no description in clear text.

### 6.2 Amount

- For a service with `fixed_price`, `amount` MUST equal `quantity` × `fixed_price`.
- For a service with `max_price`, `amount` MUST NOT be more than `quantity` × `max_price`.
- `amount` MUST NOT be more than a `charge_cap` that applies to the charge.
- When no `charge_cap` applies to the charge, in the limits of its service or of the agreement, `quantity` MUST be 1.

The last rule keeps one charge inside a known ceiling. A service priced by a small unit, such as a word, needs a `charge_cap`.

### 6.3 Which work a charge is for

Each Charge names one `open` event of the provider in `event_hash`. The `open` event says which work the charge is for (7.4). The registry MUST refuse a Charge that has no `event_hash`.

- The `open` event MUST be registered, MUST be for the same service as the charge, and MUST NOT be cancelled.
- The `terms_hash` of the charge MUST be the `terms_hash` of the `open` event. The work stays under the Terms version that was in force when the provider opened it.
- **Mode `acceptance`.** An `open` event MUST NOT have more than one charge that is pending, accepted, contested or decided. The provider can send a new charge for the same `open` event only after the earlier charge is rejected or cancelled. For a scheduled unit, the charges of every `open` event that names the unit count for this rule.
- **Mode `statement`.** An `open` event applies to the statement period in which it is registered (5.4.2). Many charges can name it. The registry MUST refuse a charge when the registration of the charge is not in that statement period.

A Charge has no `scheduled_at`. For a service with a schedule, the `open` event names the scheduled unit.

### 6.4 Checks

The registry MUST refuse a Charge when one of these is true.

1. The document does not follow sections 2 and 6.1.
2. `terms_hash` does not name a registered Terms version of the same `agreement_id`.
3. The signature is not the provider's.
4. `service` is not in the `rates` of that Terms version.
5. `amount` or `quantity` breaks 6.2.
6. `event_hash` breaks 6.3.
7. The charge goes over a limit (8.2).
8. The agreement has ended (8.6).
9. The `charge_id` is registered with a different hash (3.4).

A charge that breaks a limit is refused as a whole. The registry never registers a part of a charge.

## 7. Event

An Event is a signed statement by one role.

### 7.1 Members

| Member | Type | Required | Meaning |
|---|---|---|---|
| `spec` | string | yes | Always `"osa"`. |
| `spec_version` | string | yes | Always `"0.1"`. |
| `type` | string | yes | Always `"event"`. |
| `agreement_id` | uuid | yes | The id of the agreement. |
| `event_id` | uuid | yes | The id of the event, chosen by its author (3.4). |
| `terms_hash` | hash | yes | The Terms version that the event belongs to (7.3). |
| `kind` | string | yes | What the event says (7.2). |
| `issued_by` | string | yes | The role of the author: `client`, `provider`, `arbiter` or `registry`. |
| `issued_at` | moment | yes | The time on the author's clock. It starts no deadline (3.3). |
| `charge_hash` | hash | no | The charge that the event is about. |
| `event_hash` | hash | no | The earlier event that this event answers or is about. |
| `service` | string | no | In `open`: the service that the provider starts. In `late`: the service of a scheduled unit that has no `open` event. |
| `scheduled_at` | moment | no | In `open`: the scheduled unit that the provider starts. In `late`: a scheduled unit that has no `open` event. |
| `amount` | amount | no | In `decide`: the money awarded to the provider. |
| `body_hash` | hash | no | The hash of a body manifest: reasons, files that support them, a message (section 4). |
| `extensions` | object | yes | Data of a layer. |

An Event MUST NOT have both `charge_hash` and `event_hash`. Only `open` and `late` can have `service` and `scheduled_at`. Only `decide` can have `amount`.

### 7.2 Kinds

| `kind` | Author | Points to | Also required | Effect |
|---|---|---|---|---|
| `open` | provider | nothing | `service`, and `scheduled_at` for a service with a schedule | The provider starts a unit of work of the service (7.4). For a service with a `delivery_period` and no schedule, the delivery deadline starts. |
| `accept` | client | `charge_hash` | | The charge is accepted. |
| `contest` | client | `charge_hash` | `body_hash` | The client does not accept the charge. A dispute starts (8.5). |
| `contest` | provider | `charge_hash` | `body_hash` | The provider contests a charge that was rejected by silence. A dispute starts. |
| `decide` | arbiter | `event_hash` of the `contest` | `amount`, `body_hash` | The arbiter awards an amount from zero to the amount of the charge. |
| `cancel` | provider | `charge_hash` of its own pending charge, or `event_hash` of its own `open` | | The provider takes back the charge or the opened unit. |
| `end` | client or provider | nothing | | The agreement ends after the notice period (8.6). |
| `note` | client, provider or arbiter | `charge_hash`, `event_hash` or nothing | | No effect on the state. A message, for example the answer to a contest. |
| `silence` | registry | `charge_hash` | | The client did not answer the charge in the `acceptance_period`. `on_silence` applies to the charge. |
| `no_decision` | registry | `event_hash` of the `contest` | | The arbiter did not decide in the `decision_period`. `on_no_decision` applies to the charge. |
| `late` | registry | `event_hash` of the `open`, or nothing | `service` and `scheduled_at` when it points to nothing | The provider did not deliver the unit in the `delivery_period`. The unit is late (8.4). |
| `dormant` | registry | nothing | | No charge was registered in the `dormancy_period`. The agreement has ended (8.6). |

The last four kinds are the records of the registry (7.5). Only the registry issues them, and the registry issues no other kind.

In mode `statement`, the client accepts or contests a statement as a whole. How an Event names a statement is not final in this draft. See [open issue 5](#12-open-issues).

### 7.3 `terms_hash`

Every Event carries `terms_hash`. It ties the signature to the exact text of the agreement: `agreement_id` is only a chosen id, and it alone would let a signed event be moved to other terms with the same id.

- An Event with `charge_hash` or `event_hash` MUST have the same `terms_hash` as the document that it points to.
- Any other Event MUST have the `terms_hash` of the version in force when the event is registered.

The registry MUST refuse an Event that breaks this rule.

### 7.4 The `open` event

The provider registers an `open` event before it sends the charges for the work. Each Charge names one `open` event (6.3). An `open` event has the `terms_hash` of the version in force when it is registered (7.3), and its charges are under that version.

1. **A service with a schedule.** The `open` event MUST have `scheduled_at`. The value MUST be a scheduled unit of the service (5.4.1). The registry MUST NOT register the event before that moment. A scheduled unit MUST NOT have more than one `open` event that is not cancelled.
2. **A service with no schedule.** The `open` event MUST NOT have `scheduled_at`.
3. **Mode `acceptance`.** One `open` event is one unit of work. It has one charge at a time (6.3).
4. **Mode `statement`.** One `open` event applies to the statement period in which it is registered (5.4.2). Each charge of that period names it. A service MUST NOT have more than one `open` event that is not cancelled in one statement period.
5. **The delivery deadline.** For a service with a `delivery_period`, the deadline of a scheduled unit counts from the scheduled moment. The deadline of any other unit counts from the registration of its `open` event (8.3).
6. **A late `open` event.** The provider MAY register the `open` event of a scheduled unit at or after the delivery deadline of the unit. The time of the `open` event does not move the deadline: the unit is late when no charge for it was registered before the deadline (8.4).
7. **Cancel.** A `cancel` event that points to an `open` event takes the unit back. The registry MUST refuse a charge that names a cancelled `open` event. A scheduled unit or a statement period whose `open` event is cancelled can get a new `open` event.

A product can lock money when its registry registers an `open` event. The amount that a layer locks is the business of the layer. This specification counts only the limits (8.2), and an `open` event counts nothing toward a limit.

### 7.5 Records of the registry

When a deadline passes and the document that it waits for is not registered, the registry registers an Event that says so. Without this record, two readers with different clocks could compute different states from the same records.

| `kind` | Deadline (8.3) | The record is due when the deadline passes and | Points to |
|---|---|---|---|
| `silence` | acceptance | the charge is pending | `charge_hash` |
| `no_decision` | decision | the charge is contested | `event_hash` of the `contest` |
| `late` | delivery | no charge for the unit is registered | see below |
| `dormant` | dormancy | the agreement has not ended | nothing |

1. **Author.** `issued_by` is `registry`. The list `signatures` of the record has one entry, with the role `registry`. The registry makes the proof of that entry by its method in the Terms, with the purpose `document` (3.2). The record has an `event_id` and a `terms_hash` (7.3) as every Event, and the registry registers it as every document (3.3). Its `issued_at` is the time on the clock of the registry.
2. **Not before the deadline.** The `registered_at` of the record MUST be at or after the deadline.
3. **Before any other document.** The registry MUST register each record that is due before it registers any other document of the agreement at or after that deadline. When more than one record is due, the registry registers them in the order of their deadlines.
4. **The state changes at the record.** The effect starts when the record is registered: the charge becomes accepted or rejected, the unit becomes late, the agreement ends. Until then the charge is pending or contested, the unit is not late, and the agreement has not ended.
5. **After the record.** The registry MUST refuse an `accept` event and a `contest` event of the client for a charge that has a `silence` record. It MUST refuse a `decide` event for a `contest` that has a `no_decision` record.
6. **One record.** A deadline gets one record.
7. **After the end of the agreement.** The registry registers no `late` record and no `dormant` record for a deadline that is at or after the end of the agreement (8.6). It registers `silence` and `no_decision` records also after the end.

**How a `late` record names the unit.**

- The unit has an `open` event that is not cancelled: the record has the `event_hash` of that event. It has no `service` and no `scheduled_at`.
- The unit is a scheduled unit that has no such `open` event at its delivery deadline: the record has `service` and `scheduled_at`. It has no `event_hash`.

A unit with no schedule whose `open` event is cancelled gets no `late` record.

How a `silence` record names a statement in mode `statement` is not final in this draft. See [open issue 5](#12-open-issues).

Example. A charge is registered at `2027-01-12T13:40:05Z` and the `acceptance_period` is 3 days, so the acceptance deadline is `2027-01-15T13:40:05Z`. An `accept` event that the registry registers at 13:40:04 on 15 January is in time, and the charge is accepted. An `accept` event that reaches the registry at 13:40:05 or later is refused: the registry first registers a `silence` record with a `registered_at` of 13:40:05 or later, and `on_silence` applies. The records of this case are in [`examples/silent-acceptance`](../examples/silent-acceptance).

## 8. Rules

### 8.1 The state of a charge

The state is computed. No document stores it.

| State | How a charge gets it | Money due to the provider |
|---|---|---|
| **pending** | The charge is registered. | not yet known |
| **accepted** | An `accept` event is registered; or a `silence` record is registered and `on_silence` is `accept`; or a `no_decision` record is registered and `on_no_decision` is `accept`. | the amount of the charge |
| **contested** | A `contest` event is registered and the Terms have a `dispute` block. | not yet known |
| **decided** | A `decide` event is registered. | the awarded amount |
| **rejected** | A `silence` record is registered and `on_silence` is `reject`; or the client contests and the Terms have no `dispute` block; or a `no_decision` record is registered and `on_no_decision` is `reject`. | zero |
| **cancelled** | The provider's `cancel` event is registered while the charge is pending. | zero |

Each change of state is a registered document. Acceptance or rejection by silence is the `silence` record of the registry (7.5). Anyone who has the records computes the same state, and no clock is necessary.

The states accepted, decided and cancelled are final. A rejected charge is final unless the provider contests a rejection by silence, which is a rejection by a `silence` record.

### 8.2 Limits

The registry checks the limits when it registers a charge. For a new charge *C* of service *S*, registered at time *t*, under the Terms version *T* that its `terms_hash` names:

1. **The counted amount of an earlier charge** is its full amount while it is pending, accepted or contested, the awarded amount when it is decided, and zero when it is rejected or cancelled.
2. **`charge_cap`.** The amount of *C* MUST NOT be more than the `charge_cap` of *S* and the `charge_cap` of the agreement, where they exist.
3. **`period_caps`.** For each period cap of *S*: take the window of that period that contains *t* (2.4). Add the counted amounts of the charges of *S* registered in that window, and the amount of *C*. The sum MUST NOT be more than the cap. For each period cap of the agreement, do the same with the charges of all services.
4. **`total_cap`.** Add the counted amounts of all charges of *S*, and the amount of *C*. The sum MUST NOT be more than the `total_cap` of *S*. Do the same with all charges of the agreement and the `total_cap` of the agreement.

The caps come from *T*. The sums count the charges of every version.

Example: the agreement has a cap of 30 USDC a week. In the current week the counted amounts add up to 29.60 USDC. A charge of 0.40 USDC is registered, and the sum is 30.00 USDC. The next charge of 0.40 USDC is refused. Then the provider cancels one pending charge of 0.40 USDC of that week. The sum falls to 29.60 USDC, and a new charge of 0.40 USDC registered in the same week passes.

Only charges count toward a limit. An `open` event counts nothing (7.4).

Reaching a cap does not end the agreement. The registry refuses charges until a new window starts or a new Terms version raises the cap.

### 8.3 Deadlines

| Deadline | Starts at | Length | When it passes |
|---|---|---|---|
| Delivery of a scheduled unit | the scheduled moment | `delivery_period` | The registry registers a `late` record. The unit is late (8.4). |
| Delivery of a unit with no schedule | the registration of the `open` event | `delivery_period` | The registry registers a `late` record. The unit is late (8.4). |
| Acceptance of a charge, mode `acceptance` | the registration of the charge | `acceptance_period` | The registry registers a `silence` record. `on_silence` applies to the charge. |
| Acceptance of a statement, mode `statement` | the end of the statement period | `acceptance_period` | The registry registers a `silence` record. `on_silence` applies to each pending charge of the statement. |
| Answer to a contest | the registration of the `contest` | `response_period` | No record. The arbiter decides from the documents that it has. |
| Decision | the end of the response period | `decision_period` | The registry registers a `no_decision` record. `on_no_decision` applies to the charge. |
| Notice | the registration of the `end` event | `notice_period` | No record. The agreement ends. |
| Dormancy | `term.starts_at`, then the registration of each charge | `dormancy_period` | The registry registers a `dormant` record. The agreement ends. |

**The moment of the deadline is already late.** A deadline is the start moment plus the length (2.4). A document is in time only when its `registered_at` is earlier than the deadline. A document with a `registered_at` that equals the deadline is not in time.

What the registry does with a document that is not in time:

- An `accept` event or a `contest` event of the client at or after the acceptance deadline: refused. The `silence` record comes first (7.5), and after it the charge is not pending.
- A `decide` event at or after the decision deadline: refused. The `no_decision` record comes first, and after it the charge is not contested.
- A Charge at or after the delivery deadline of its unit: registered. The `late` record comes first, and the unit is late (8.4).
- An answer to a contest at or after the response deadline: registered. It is a `note` event, and the arbiter MAY decide from the response deadline on (8.5).

The records of the registry follow 7.5. No rule extends a deadline when the registry is slow or not available ([section 11](#11-security-and-privacy)).

### 8.4 Late delivery

A unit is **late** when no charge for it is registered before its delivery deadline. The registry then registers a `late` record (7.5), and the unit is late from the registration of that record.

- The provider MAY still deliver. A charge for a late unit is a valid charge. A scheduled unit that has no `open` event needs its `open` event first (7.4).
- The client chooses what happens next: accept the charge, contest it, or end the agreement.
- When the client does not answer a late charge, `on_silence` applies as for any other charge. A layer can set a stricter rule.
- While a late unit has no accepted charge, an `end` event of the client takes effect when it is registered, with no notice period.

A late unit is not cancelled by itself.

### 8.5 Disputes

A `contest` event does not make a new charge. It points to the charge, and the later `decide` event gives the amount.

1. The client registers a `contest` for a pending charge before the acceptance deadline. The `body_hash` names the reasons and the files that support them.
2. The other party can answer before the response deadline. The answer is a `note` event with the `event_hash` of the contest and a `body_hash`.
3. The arbiter gets the documents and the private content from the parties and checks the content against the hashes.
4. The arbiter registers a `decide` event with an `amount` from zero to the amount of the charge. The arbiter MUST NOT decide before the answer is registered or the response deadline has passed, whichever comes first.
5. When a party does not answer in time, the arbiter decides from what it has. Silence of one party does not make the other party win.
6. When the arbiter does not decide before the decision deadline, the registry registers a `no_decision` record (7.5) and `on_no_decision` applies: the charge is accepted in full or rejected.

When the Terms have no `dispute` block, a `contest` by the client rejects the charge, and that is final.

### 8.6 The end of the agreement

The agreement ends at the earliest of:

- `term.ends_at`, when the Terms have it;
- the registration of an `end` event plus `notice_period`, or the registration itself in the case in 8.4;
- the registration of a `dormant` record. The registry registers it when `dormancy_period` has passed with no registered charge (7.5). A `note` event does not restart this period.

After the end, the registry MUST refuse new `open` events and new charges. The end stops only new work. Events about registered charges (`accept`, `contest`, `note`, `decide`) and the `silence` and `no_decision` records of the registry are still registered, and the deadlines of those charges still run, until every charge has a final state.

## 9. The registry

The registry is the party that makes the set of documents one ordered record.

The registry MUST:

1. check each document against the JSON profile (2.2) and the members of its type;
2. check the hash of the document and the proof of each role that signs it (3.1, 3.2);
3. for Terms, check the object of each role and of each attester by the rules of its method, and refuse Terms that name a method that the registry cannot check (3.2);
4. check every hash that the document points to: the target is registered and belongs to the same agreement;
5. run the checks of the type: 5.1 and 5.9 for Terms, 6.4 for a Charge, 7.2 to 7.4 for an Event;
6. refuse a document that fails a check, and register nothing of it;
7. register an accepted document: record `registered_at`, name the registration of the last record of the agreement in `previous_hash`, compute the registration hash, which covers the list `signatures` of the record, and make its proof for that hash (3.3);
8. register its own record when a deadline passes with no answer, before any other document of the agreement (7.5);
9. keep the records in the order of the chain (3.3);
10. give each party of the agreement every record of the agreement.

The registry is responsible for its speed and for its honesty. The client and the provider select the registry when they sign the Terms ([section 11](#11-security-and-privacy)).

The registry does not judge the work. It checks what a machine can check. The quality of a delivery is the business of the client and, in a dispute, of the arbiter.

The registry does not need the private content, and it does not need to hold money. A product can combine the registry with other functions, for example escrow. Those functions are a layer.

## 10. Layers and extensions

A layer is a product or a protocol that uses OSA and adds what OSA leaves out: accounts, discovery, the way two parties agree on the price, the transport and storage of private content, payment, escrow, fees, user interfaces.

- A layer puts its data into `extensions` of a document. `extensions` is inside the document, so it is hashed and signed with it.
- A layer SHOULD put its members under one name of its own, for example `"extensions": {"example.com": {…}}`.
- The checks of this specification never depend on `extensions`. A document that is valid stays valid when its `extensions` are ignored.
- A layer MAY describe a method (3.2.1). The description gives each thing that 3.2.1 lists, and the method follows the rules of 3.2.1.
- A layer MAY make the rules stricter. It MAY, for example, allow only one service in an agreement or ask for explicit acceptance of a late charge. A layer MUST NOT make a document valid that this specification refuses.

A fee of a registry or a marketplace is not a member of the Terms. A registry can change its fee, and a fee in every agreement would be hard to change. See [open issue 9](#12-open-issues).

## 11. Security and privacy

- **A signature has a marker.** A signature over 32 bare bytes can also be a valid signature for a different system that signs a 32-byte hash. In the method `ed25519`, the signed message thus starts with `osa:document:`, `osa:registration:` or `osa:attestation:` (3.2.2), and a signature for one purpose is not a valid signature for a different purpose. A signer computes the hash from the document, so that no one can give it a hash of unknown content to sign. The marker does not protect a key that signs any bytes that a different system gives to it.
- **Weak public keys.** For a public key of small order, a person with no private key can make a signature that is valid. Libraries also differ for such a key: one library accepts the signature, and a different library refuses it. The key rule (3.2.2) refuses such a key in the Terms.
- **The method is in the Terms, and the proofs are in the registration.** The method of a role is in the Terms, under the proofs of the client and the provider, and no one can change it after they sign. A record does not name a method, so no one can move a proof to a different method. The registration hash covers the list `signatures` of the record (3.3). A registry that changes a proof of a registered record makes a second registration with the same `previous_hash`, and that is proof against the registry.
- **What a method asks a reader to trust.** With the method `ed25519`, a reader trusts no one for a proof. With the method `attested`, a reader trusts the attester. A method of a layer can ask for more, for example for data that is not in the record. The description of a method says whom a reader trusts (3.2.1). The method of each role is in the Terms, so a party sees it before it signs. A party that signs Terms accepts the methods of the other roles.
- **A role with the method `attested`.** The proofs of such a role are the word of its attester (3.2.3). The attester can make a proof for a document that the holder of the role did not approve. This includes the Terms: no record shows that the holder selected the attester. The records say this openly: a reader sees in the Terms that the role has no key, and who speaks for it. Three things limit the attester. The registration hash covers its proofs, so it cannot change a proof or the evidence of a proof after the registration. It keeps the evidence, and a person who gets the evidence can check it against the hash in the proof. It sends to the holder a copy of each record, when it follows 3.2.3. When the attester is also the registry, one organisation makes the proofs of the role and sets the time and the order, so it can make each record of that role alone. When the attester of a party is the other party, or is under its control, that party can make each document of the two parties alone. A reader SHOULD accept the proofs of an attester only when it knows the attester and has a cause to trust it.
- **No key rotation.** The object of a party is fixed for all versions of an agreement. With the method `ed25519`, the key of the party is thus fixed. A party that loses its key cannot sign under the agreement. A stolen key signs valid documents. With the method `attested`, the attester and its key are fixed in the same way. The holder of the role can change its password or its device at the attester, because these are not in the Terms.
- **The registry sets the time and the order.** Deadlines count from `registered_at`, not from the clock of a party, and the order of the records is the order of the chain that the registry builds (3.3). A registry can delay a document, hold it or refuse it, and it can register its own record late. This is not a defect of the format. The registry is responsible for its speed and for its honesty, and the client and the provider select the registry when they sign the Terms. No rule extends a deadline when the registry is slow or not available.
- **What the registry cannot do.** It cannot make a document of a party that has the method `ed25519`, because it does not have the party's key. It can make a document of a party when it is the attester of that party. Its own proof ties it to each registration hash, and thus to the time that it recorded, to the proofs that it checked and to all the records before it. When the registry changes a record, or puts a record in or takes a record out before the end of the chain, the new chain and a copy of the old chain have two registrations with different registration hashes and the same `previous_hash`, or two first registrations. That is proof against the registry (3.3). Each party SHOULD keep its copies of all records.
- **Time zone data.** Calendar units and schedules are computed with the IANA time zone database (2.4). A new release of the database can change the rules of a zone for a future date. Two implementations with different releases can then compute different deadlines from the same documents. This draft does not say which release applies. This is a known limit. An agreement with `UTC` as its `term.timezone` does not have it.
- **Replay.** `terms_hash` in every Charge and Event ties the signature to one exact Terms version. The ids make a repeated document harmless (3.4).
- **Unknown members.** A document with an unknown member is refused. A signed document can therefore not carry a meaning that one side reads and the other side ignores. Data in `extensions` is signed too, and the layer that defines it says what it means.
- **What is visible.** The documents show the parties, the prices, the amounts and the times to the registry and to anyone who gets the records. The content of the work is not in them. The salt in a manifest stops guessing a short text from its hash. The evidence of the method `attested` is private also, and it has a salt for the same cause.
- **Clocks.** `issued_at` is not trusted. It can be wrong or false with no effect on a deadline.

## 12. Open issues

The text above is the current draft. These points are not final, and several of them can change the bytes that are hashed and signed. A closed issue keeps its number, because other text names the issues by number.

1. **Encoding of hashes, keys and signatures.** The draft uses hex for hashes. The method `ed25519` uses base58 for keys and signatures, and signs a marker and the hash (3.2.2). The alternative is JWS with a detached payload over the canonical form. A different key type is a different method (3.2.1), and this draft describes no method for one.
2. **Purpose prefix for signatures.** Closed on 15 December 2026. In the method `ed25519`, the signed message starts with a marker: `osa:document:` for a document, `osa:registration:` for a registration and `osa:attestation:` for an attestation (3.2.2).
3. **Order of the records in the registration.** Closed on 15 December 2026. The registration names the registration before it in the member `previous_hash`, and the registrations of an agreement make one chain (3.3).
4. **When an `open` event is necessary.** Closed on 15 December 2026. Each Charge names an `open` event, and the `open` event of a scheduled unit names the unit in `scheduled_at` (6.3, 7.4).
5. **How an Event names a statement.** A statement has no hash. Candidates: the members `service` and `statement_at` (the moment the period closed) in the Event, or the `event_hash` of the `open` event of that period. The same question applies to the `silence` record of a statement.
6. **Cancel of one late unit by the client.** In this draft only the provider cancels. A client that does not want one late unit contests its charge or ends the agreement.
7. **`body_hash` in `contest` and `decide`.** The draft makes it required.
8. **Redo after a decision.** A `decide` event that awards zero and gives the provider a new deadline for the same unit is not in the draft.
9. **Receipts and fees.** A record of each money movement, with the fee that the registry took and the hash of its published fee schedule, signed by the registry. The value `registry` of `issued_by` exists only for the four kinds in 7.5, so a receipt needs a new kind.
10. **Encryption of private content.** The draft leaves it to a layer. Every hash is over clear text, so the people who can read the content can change later.
11. **Parties with no key of their own.** Closed on 15 December 2026. Such a party has the method `attested`: a third party, the attester, makes its proofs, and a reader trusts the attester (3.2.3).
12. **Pause.** The draft has no way to suspend an agreement and resume it.
13. **Part acceptance by the client.** In the draft the client accepts or contests a whole charge. Only the arbiter can award a part.
14. **Work that is open when the agreement ends**, and the time limit for a provider's contest of a rejection by silence.
15. **Formats of `parties.*.id`, `registry.id` and `asset.id`.** The method of a role says what its `id` means (3.2.1). With the two methods of this draft the `id` is a free string. `asset.id` is a free string.
16. **The recurrence rule profile.** Which parts of RFC 5545 are allowed in `schedule_rrule`. Section 2.4 gives the rules for the month end and for clock changes, and a set of test cases for them is still missing.
17. **Rules that are drafted but not yet tested by an implementation:** the amendment rules in 5.9, the counted amounts in 8.2, the end with no notice in 8.4, the timing of a dispute in 8.5.
18. **Methods that use data that is not in the record.** Section 3.2.1 permits a method whose check uses such data, for example the keys that an account had on a chain at one block. These points are open: which member of the record names the data and who writes it, when a reader accepts a block as final, and how far the time of the block can be from `registered_at`. When the signer selects the block, it can select an old block in which a key that the account removed later was still valid. A proposal is that the registry names the block when it registers the document.
19. **The evidence of the method `attested`.** The strings of `authenticated_by` are free. The draft does not say how long the attester keeps the evidence, and it leaves to a layer who gets the evidence in a dispute.

Comments are welcome as issues in the repository.

## 13. References

- **BCP 14**: RFC 2119, *Key words for use in RFCs to Indicate Requirement Levels*, and RFC 8174.
- **RFC 3339**: *Date and Time on the Internet: Timestamps*.
- **RFC 5545**: *Internet Calendaring and Scheduling Core Object Specification (iCalendar)*.
- **RFC 7493**: *The I-JSON Message Format*.
- **RFC 8032**: *Edwards-Curve Digital Signature Algorithm (EdDSA)*.
- **RFC 8259**: *The JavaScript Object Notation (JSON) Data Interchange Format*.
- **RFC 8785**: *JSON Canonicalization Scheme (JCS)*.
- **RFC 9562**: *Universally Unique IDentifiers (UUIDs)*.
- **FIPS 180-4**: *Secure Hash Standard* (SHA-256).
- **IANA Time Zone Database**: https://www.iana.org/time-zones

## Appendix A. Related work

This appendix gives information. It is not part of the rules.

OSA follows the pattern of a mandate with pulled payments, known from SEPA Direct Debit and from Variable Recurring Payments in UK Open Banking: the payer agrees to limits one time, and the payee then claims inside those limits.

Three public drafts describe agreements for work done by AI agents. Each of them covers one task with one delivery and one settlement. As read on 8 December 2026, none of them has repeating work, caps for a period or a change of the agreement after signing.

| Draft | Source |
|---|---|
| PACT, `draft-laxsharma-pact-01` | https://www.ietf.org/archive/id/draft-laxsharma-pact-01.txt |
| VCAP, `draft-stone-vcap-02` | https://www.ietf.org/archive/id/draft-stone-vcap-02.txt |
| Agent Service Agreements, whitepaper 1.0.0 | https://github.com/agent-service-agreements/agent-service-agreements |

Payment protocols move money for a request or a purchase. OSA does not move money. A layer can use such a protocol to pay what the OSA records say is due.
