# Example: one job, a client that signs with a NEAR wallet

A client orders one audit of a site at a fixed price of 15 USDC. The provider delivers on time and the client accepts. The client has a NEAR account, and it signs each of its documents with its wallet: the wallet signs a message that has the hash of the document. This is the method [`nep413`](../../methods/nep413.md) of the [specification](../../spec/osa-0.1.md).

The job, the brief and the delivery are the same as in [`examples/single-job`](../single-job). The agreement is a different one: it has its own `agreement_id`, so its records make a chain of their own.

```mermaid
sequenceDiagram
    participant W as Wallet of the client
    participant C as Client
    participant R as Registry
    participant P as Provider
    C->>W: message with the hash of the Terms
    W->>C: signature
    C->>R: Terms, signed
    P->>R: Terms, signed with its key
    Note over R: registers the Terms
    P->>R: Event open
    Note over R: registers the Event, the delivery deadline starts
    P->>R: Charge with the hash of the delivery
    Note over R: registers the Charge, the acceptance deadline starts
    C->>W: message with the hash of the Event accept
    W->>C: signature
    C->>R: Event accept, signed
    Note over R: registers the Event, the charge is accepted
```

[`records.json`](records.json) holds the four records in the order of registration and the two manifests of private content. The first column of the table is the position of the record, counted along the chain of registrations from the first record. It is not a member of the record.

| # | Document | Signed by | Registered at | What it does |
|---|---|---|---|---|
| 1 | Terms v1 | client, with its wallet, and provider | 2027-01-11T07:50:03Z | One service `site_audit`, 15 USDC, delivery in 2 days, acceptance in 3 days. The client has the method `nep413`. |
| 2 | Event `open` | provider | 2027-01-11T08:06:01Z | The provider starts the work. The delivery is due before 2027-01-13T08:06:01Z. |
| 3 | Charge | provider | 2027-01-12T13:40:05Z | 15 USDC for 1 audit. The client can answer before 2027-01-15T13:40:05Z. |
| 4 | Event `accept` | client, with its wallet | 2027-01-13T07:15:02Z | The client accepts the charge. |

## The client in the Terms

```json
{
  "id": "alice.near",
  "method": "nep413",
  "key": "Bo1UJCvMCGnoBH9JNubSS8rgR6wyuXe4wkdQZ4B84vTi"
}
```

The `key` is the key with which the wallet of the client signs. A wallet writes it as `ed25519:Bo1UJCvMCGnoBH9JNubSS8rgR6wyuXe4wkdQZ4B84vTi`. The `id` is a name for people. The provider has a key of its own, with the method `ed25519`.

## A proof of the client

For the fourth record, the product gives these values to the wallet:

| Value of NEP-413 | Value |
|---|---|
| `message` | `osa:document:7a39296057100133f9c647ee1132f6d9c68f0b40dd4720de83457ddeb1c7ecde` |
| `nonce` | the 32 bytes of the hash `7a39296057100133f9c647ee1132f6d9c68f0b40dd4720de83457ddeb1c7ecde` |
| `recipient` | `osa:registry.example` |

The hash is the document hash of the `accept` Event, and the recipient is the text `osa:` and then the `id` of the registry in the Terms. The wallet makes the payload of NEP-413 from these values. It signs the SHA-256 hash of the tag of NEP-413 and the payload, `d13400eeb4e1d665b1673ab149e8d03e19d02f435659a8ab5c58354ff1c89ff9`. The [description of the method](../../methods/nep413.md#the-check) shows each of those bytes.

The entry of the client in the fourth record:

```json
{
  "role": "client",
  "proof": {
    "signature": "4N4CkyPvZ2Uc1XJWzXwTmcfeQre8aBgqJgN2KKAZvwUZLeg6jLxQM96WQgqbCyBzG1tE5EmwvE2TzDUVrbELQmbx"
  }
}
```

The proof has only the signature. The key is in the Terms, and a reader computes the message, the nonce and the recipient from the record and from the Terms.

## What these records prove

- The key of the client signed the hash of the Terms and the hash of the `accept` Event, for the registry `registry.example`. Only a holder of the private key can make these proofs, so the registry cannot make a record of the client.
- The records do not prove that the key is a key of the account `alice.near`. The provider accepted the key of the client when it signed the Terms.
- The records do not prove that the client read the documents. The wallet shows a hash, and the client compares it with the hash that it computed from the document.
- The provider signs with its own key. The registry cannot make a record of the provider.

The private content is in [`files`](files): `pages.csv` belongs to the brief, `audit.md` is the delivery. In a real agreement these files and the manifests are not public.

## Test keys

The keys and the salts are made from fixed text by [`tools/build_example.py`](../../tools/build_example.py), so that the build gives the same records each time. Everyone can compute the private keys. Never use them for anything else.

The name `alice.near` is only an example. This example does not read the NEAR network, and it says nothing about a real account of that name. No wallet made these signatures: the script signs the bytes that a wallet signs.

## Build and check

```bash
.venv/bin/python tools/build_example.py
```

```bash
.venv/bin/python tools/verify.py examples/nep413-client
```
