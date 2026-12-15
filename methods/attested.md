# The method `attested`

This text is a part of the [OSA specification](../spec/osa-0.1.md), version 0.1, working draft. It is the description of one method. [Section 3.2.1](../spec/osa-0.1.md#321-methods) of the specification gives the rules of a method and the list of the methods, and the parts of this text are in the order of that section. A section number in this text, for example 3.1, is a section of the specification.

The method `attested` is for a role whose holder has no key, for example a person who signs in to a product with a password. An organisation that the Terms name, the **attester**, makes the proofs of the role. In each proof, the attester states that the holder of the role approved the document.

## The members in Terms

In addition to `id` and `method`, the object of the role has the member `attester` and no other member.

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

## The roles

The method has only the purpose `document`. Thus:

1. The client, the provider and the arbiter can have this method. Each of them can have a different attester.
2. The registry MUST NOT have this method.
3. An attester MUST NOT have this method. An attester has no attester of its own.

An attester can be the registry. It can also be an organisation that has no role in the agreement.

## The proof

A proof has these members and no other member.

| Member | Type | Required | Meaning |
|---|---|---|---|
| `evidence_hash` | hash | yes | The hash of the evidence of this proof. See [The evidence](#the-evidence). |
| `attester_proof` | object | yes | The proof of the attester for the attestation hash, with the purpose `attestation`. The method of the attester defines its members. |

## The attestation hash

The attestation hash is SHA-256 over the canonical form (3.1) of an object with these members and no other member. It is written in lower-case hex.

| Member | Value |
|---|---|
| `document_hash` | The hash of the document that the role signs. |
| `evidence_hash` | The `evidence_hash` of the proof. |
| `role` | The role of the entry: `client`, `provider` or `arbiter`. |

The role is in this object because one attester can make the proofs of two roles for one document, for example the proofs of the client and of the provider for the same Terms.

## The check

A proof is valid when its `attester_proof` is a valid proof of the attester for the attestation hash, with the purpose `attestation`, by the method of the attester. The reader computes the attestation hash from the `document_hash` of the record, the `evidence_hash` of the proof and the `role` of the entry. The check does not use the evidence. The result is "cannot check" when the reader cannot check the method of the attester.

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

## The values that the check refuses

The registry MUST refuse Terms when one of these is true:

1. The registry has the method `attested`, or an attester has it.
2. The object `attester` breaks a rule of the method of the attester. With the method `ed25519` or `nep413`, that rule is [the key rule](ed25519.md#the-key-rule).
3. The registry cannot check the method of an attester (3.2).

A reader that checks the records refuses Terms for the causes 1 and 2 also.

A registry can accept only some attesters. It MAY refuse Terms that name an attester that it does not accept.

## The evidence

The evidence is the record that the attester made when the holder of the role approved the document. It is a JSON object with these members and no other member:

| Member | Type | Required | Meaning |
|---|---|---|---|
| `salt` | string | yes | At least 32 characters of lower-case hex from a random source. Without it, the evidence could be guessed from its hash. |
| `document_hash` | hash | yes | The hash of the document that the holder approved. |
| `role` | string | yes | The role: `client`, `provider` or `arbiter`. |
| `id` | string | yes | The `id` of the role in the Terms. |
| `authenticated_by` | list | yes | How the attester identified the holder of the role: one string for each check that the holder passed, for example `password`, `email_code`, `passkey` or `api_token`. The list has at least one string, and it has no string two times. This draft does not fix the strings. |
| `approved_at` | moment | yes | The time on the clock of the attester when the holder approved the document. It is the word of the attester, and it starts no deadline. |
| `extensions` | object | yes | Data of a layer, for example the network address of the holder. An empty object when there is none. |

The hash of the evidence is SHA-256 over its canonical form, as for a document. The evidence follows the JSON profile in 2.2. The evidence is private: it is not in a record, and a proof has only its hash. The registration hash covers the proof (3.3), so the attester cannot give different evidence for the proof after the registration: different evidence has a different hash.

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

## The duties of the attester

A reader cannot check these duties from the records.

1. The attester MUST identify the holder of the role, and it MUST make a proof only after the holder approved the document. Before the approval, the attester MUST give the document to the holder, so that the holder knows what it approves. How the holder approves, for example with a button in a product or with a request from a program, is the business of a layer.
2. The attester MUST compute the document hash from the document (3.2).
3. The attester MUST make the evidence before it makes its proof, and it MUST keep the evidence. This draft does not say for how long.
4. The attester MUST give the evidence of a proof to the holder of the role when the holder asks for it. A layer says who else gets the evidence, for example the arbiter in a dispute.
5. The attester SHOULD send to the holder a copy of each registered record that has a proof of the role, for example by email. The holder then knows each document that has a proof in its name, and it has a copy that the attester cannot change.

A person who gets the evidence MUST check it before they rely on it. Its hash is the `evidence_hash` of the proof. Its `document_hash` is that of the record, its `role` is that of the entry, and its `id` is the `id` of the role in the Terms.

## The data that is not in the record

The check uses none.

## Trust

A reader trusts the attester. The attester can make a valid proof for a document that the holder of the role did not approve, and no check of the records finds that. A valid proof says two things only: the attester states that the holder approved the document, and the attester gave the hash of its evidence before the registration. A reader sees only that hash, and the records do not show that the evidence exists.

The holder of the role trusts the attester also. The attester can make no proof for a document that the holder approved. The holder then cannot sign, because only the attester makes the proofs of the role. For example, when the attester of a client makes no proof for a `contest` event, the client does not contest the charge, and `on_silence` applies to the charge (7.5). No record shows the cause.

When the attester has the method `ed25519` or `nep413`, the reader trusts no one else for the proof. [Section 11](../spec/osa-0.1.md#11-security-and-privacy) says more.

## Test records

The records of [`examples/attested-client`](../examples/attested-client) are records that the check accepts. [`tools/test_verify.py`](../tools/test_verify.py) has records that it refuses.
