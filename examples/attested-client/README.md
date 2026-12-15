# Example: one job, a client with no key

A client orders one audit of a site at a fixed price of 15 USDC. The provider delivers on time and the client accepts. The client has no key: it signs in to the product of the registry with a password and a code from an email. The registry is the **attester** of the client: it states in each record of the client that the client approved the document. This is the method [`attested`](../../methods/attested.md) of the [specification](../../spec/osa-0.1.md).

The job, the brief and the delivery are the same as in [`examples/single-job`](../single-job). The agreement is a different one: it has its own `agreement_id`, so its records make a chain of their own.

```mermaid
sequenceDiagram
    participant C as Client, no key
    participant R as Registry and attester
    participant P as Provider
    C->>R: signs in, reads the Terms, approves
    Note over R: makes the evidence and the proof of the client
    P->>R: Terms, signed with its key
    Note over R: registers the Terms
    P->>R: Event open
    Note over R: registers the Event, the delivery deadline starts
    P->>R: Charge with the hash of the delivery
    Note over R: registers the Charge, the acceptance deadline starts
    C->>R: signs in, reads the Charge, approves an Event accept
    Note over R: makes the evidence and the proof of the client
    Note over R: registers the Event, the charge is accepted
```

[`records.json`](records.json) holds the four records in the order of registration, the two manifests of private content, and the evidence of the two proofs of the client. The first column of the table is the position of the record, counted along the chain of registrations from the first record. It is not a member of the record.

| # | Document | Signed by | Registered at | What it does |
|---|---|---|---|---|
| 1 | Terms v1 | client, by its attester, and provider | 2027-01-11T07:50:03Z | One service `site_audit`, 15 USDC, delivery in 2 days, acceptance in 3 days. The client has the method `attested`. |
| 2 | Event `open` | provider | 2027-01-11T08:06:01Z | The provider starts the work. The delivery is due before 2027-01-13T08:06:01Z. |
| 3 | Charge | provider | 2027-01-12T13:40:05Z | 15 USDC for 1 audit. The client can answer before 2027-01-15T13:40:05Z. |
| 4 | Event `accept` | client, by its attester | 2027-01-13T07:15:02Z | The client accepts the charge. |

## The client in the Terms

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

The object `attester` is equal to the object `registry` of the same Terms, because the registry is the attester. A different organisation can be the attester. The object `attester` then has the `id` and the key of that organisation. The provider has a key of its own, with the method `ed25519`.

## A proof of the client

The entry of the client in the fourth record:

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

The attester signs the attestation hash. That hash covers the document hash, the hash of the evidence and the role. The signed message starts with `osa:attestation:`, so the same key of the registry makes three kinds of signatures that cannot take the place of each other: for a registration, for a record of its own, and for an attestation.

## The evidence

The evidence of that proof, from the member `evidence` of `records.json`:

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

In a real agreement the evidence is private. The attester keeps it, and it gives it to the client when the client asks. The evidence is here so that every hash can be checked.

## What these records prove

- The registry states, as the attester, that the holder of the account `registry.example/users/alice` approved the Terms and the `accept` event.
- The registry had the evidence of each approval when it registered the record: the registration hash covers the proof, and the proof has the hash of the evidence. The registry cannot give different evidence later to a person who has a copy of the record, because different evidence has a different hash.
- The records do not prove that the client approved. In this example one organisation makes the proofs of the client and sets the time and the order, so it can make each record of the client alone. A reader accepts these records only when it trusts the registry.
- The provider signs with its own key. The registry cannot make a record of the provider.

The private content is in [`files`](files): `pages.csv` belongs to the brief, `audit.md` is the delivery. In a real agreement these files and the manifests are not public.

## Test keys

The keys and the salts are made from fixed text by [`tools/build_example.py`](../../tools/build_example.py), so that the build gives the same records each time. Everyone can compute the private keys. Never use them for anything else.

## Build and check

```bash
.venv/bin/python tools/build_example.py
```

```bash
.venv/bin/python tools/verify.py examples/attested-client
```
