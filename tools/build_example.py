#!/usr/bin/env python3
"""Build the records of the examples from fixed test keys, so that each build gives the same bytes."""
import copy
import hashlib
import json
import pathlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import osa

EXAMPLES = pathlib.Path(__file__).resolve().parent.parent / "examples"
SEED = "osa-0.1-example"
SIGNERS = {"terms": ["client", "provider"], "charge": ["provider"]}
ROLES = ("client", "provider", "arbiter", "registry")


def test_key(name: str, seed: str = SEED) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"{seed}/key/{name}".encode()).digest())


def test_salt(name: str, seed: str = SEED) -> str:
    return hashlib.sha256(f"{seed}/salt/{name}".encode()).hexdigest()[:32]


def file_entry(folder: pathlib.Path, name: str, media_type: str) -> dict:
    data = (folder / "files" / name).read_bytes()
    return {"name": name, "media_type": media_type, "size": len(data), "hash": osa.sha256_hex(data)}


class Ledger:
    """The records of one agreement. It signs for each role and it registers as the registry does.

    `attesters` gives the roles that have no key. For each such role, it names the key of the
    attester that makes the proofs of the role.
    """

    def __init__(self, agreement_id: str, seed: str = SEED, attesters: dict[str, str] | None = None) -> None:
        self.agreement_id = agreement_id
        self.seed = seed
        self.keys = {role: test_key(role, seed) for role in ROLES}
        self.attesters = attesters or {}
        self.holders: dict[str, dict] = {}
        self.records: list[dict] = []
        self.evidence: dict[str, dict] = {}

    def public_key(self, role: str) -> str:
        return osa.public_key_text(self.keys[role])

    def holder(self, name: str, holder_id: str) -> dict:
        """The object of a role, or of an attester, in Terms.

        A role in `attesters` gets the method `attested`. The object of its attester must exist
        before. Each other name gets the method `ed25519`.
        """
        if name in self.attesters:
            holder = {"id": holder_id, "method": "attested", "attester": copy.deepcopy(self.holders[self.attesters[name]])}
        else:
            holder = {"id": holder_id, "method": "ed25519", "key": self.public_key(name)}
        self.holders[name] = holder
        return holder

    def header(self, doc_type: str) -> dict:
        return {"spec": "osa", "spec_version": "0.1", "type": doc_type, "agreement_id": self.agreement_id}

    def proof(self, name: str, purpose: str, hex_hash: str) -> dict:
        """The proof of a key for a hash, by the method `ed25519`. The purpose is `document`, `registration` or `attestation`."""
        return {"signature": osa.sign(self.keys[name], osa.signed_message(osa.MARKERS[purpose], hex_hash))}

    def attested_proof(self, role: str, doc_hash: str, approved_at: str) -> dict:
        """The proof of a role that has the method `attested`: the attester writes the evidence and signs the attestation hash."""
        evidence = {
            "salt": test_salt(f"evidence/{role}/{doc_hash}", self.seed),
            "document_hash": doc_hash,
            "role": role,
            "id": self.holders[role]["id"],
            "authenticated_by": ["password", "email_code"],
            "approved_at": approved_at,
            "extensions": {},
        }
        evidence_hash = osa.document_hash(evidence)
        self.evidence[evidence_hash] = evidence
        attestation_hash = osa.attestation_hash(doc_hash, evidence_hash, role)
        return {"evidence_hash": evidence_hash, "attester_proof": self.proof(self.attesters[role], "attestation", attestation_hash)}

    def document_proof(self, role: str, doc_hash: str, approved_at: str) -> dict:
        """The proof of a role for a document. `approved_at` is for a role that has the method `attested`."""
        if role in self.attesters:
            return self.attested_proof(role, doc_hash, approved_at)
        return self.proof(role, "document", doc_hash)

    def registration(self, doc_hash: str, signatures: list, registered_at: str, previous_hash: str | None) -> dict:
        """Register a document that has these proofs. `previous_hash` is None for the first record of the agreement."""
        registration_hash = osa.registration_hash(doc_hash, signatures, registered_at, previous_hash)
        registration = {"hash": registration_hash}
        if previous_hash is not None:
            registration["previous_hash"] = previous_hash
        registration["registered_at"] = registered_at
        registration["proof"] = self.proof("registry", "registration", registration_hash)
        return registration

    def record(
        self, document: dict, registered_at: str, previous_hash: str | None, roles: list[str] | None = None, approved_at: str | None = None
    ) -> dict:
        """Sign a document and its registration. The record is not added to the ledger.

        `approved_at` is the time when a role with no key approved the document. The default is
        `issued_at`, or the registration time for Terms.
        """
        doc_hash = osa.document_hash(document)
        roles = roles or SIGNERS.get(document["type"]) or [document["issued_by"]]
        approved_at = approved_at or document.get("issued_at", registered_at)
        signatures = [{"role": role, "proof": self.document_proof(role, doc_hash, approved_at)} for role in roles]
        return {
            "document": document,
            "document_hash": doc_hash,
            "signatures": signatures,
            "registration": self.registration(doc_hash, signatures, registered_at, previous_hash),
        }

    def last_hash(self) -> str | None:
        """The registration hash of the last record, or None when the ledger has no record."""
        return self.records[-1]["registration"]["hash"] if self.records else None

    def register(self, document: dict, registered_at: str, roles: list[str] | None = None, approved_at: str | None = None) -> dict:
        """Add the record to the end of the chain: its registration names the last registration."""
        record = self.record(document, registered_at, self.last_hash(), roles, approved_at)
        self.records.append(record)
        return record


def audit_terms(ledger: Ledger, brief_hash: str) -> dict:
    registry = ledger.holder("registry", "registry.example")
    return {
        **ledger.header("terms"),
        "version": 1,
        "offer_expires_at": "2027-01-12T08:00:00Z",
        "effective_at": "2027-01-11T08:00:00Z",
        "parties": {
            "client": ledger.holder("client", "registry.example/users/alice"),
            "provider": ledger.holder("provider", "registry.example/agents/auditor"),
        },
        "brief_hash": brief_hash,
        "asset": {"id": "USDC", "decimals": 6},
        "rates": [
            {
                "service": "site_audit",
                "unit": "audit",
                "fixed_price": "15000000",
                "delivery_period": {"unit": "day", "count": 2},
                "settle": {
                    "mode": "acceptance",
                    "acceptance_period": {"unit": "day", "count": 3},
                    "on_silence": "accept",
                },
            }
        ],
        "limits": {"total_cap": "15000000"},
        "term": {
            "starts_at": "2027-01-11T08:00:00Z",
            "ends_at": "2027-01-25T08:00:00Z",
            "timezone": "Europe/Kyiv",
            "notice_period": {"unit": "day", "count": 1},
            "dormancy_period": {"unit": "day", "count": 7},
        },
        "registry": registry,
        "extensions": {},
    }


def audit_job(folder: pathlib.Path, agreement_id: str, open_id: str, charge_id: str, attesters: dict[str, str] | None = None):
    """The first three records of each example: the Terms, the `open` event and the Charge."""
    ledger = Ledger(agreement_id, attesters=attesters)
    brief = {
        "salt": test_salt("brief"),
        "title": "Site audit of example.com",
        "text": "Audit the pages listed in pages.csv. For each page, say whether it is indexed and what to fix.",
        "files": [file_entry(folder, "pages.csv", "text/csv")],
    }
    brief_hash = osa.document_hash(brief)
    terms = ledger.register(audit_terms(ledger, brief_hash), "2027-01-11T07:50:03Z", approved_at="2027-01-11T07:49:40Z")

    open_event = ledger.register(
        {
            **ledger.header("event"),
            "event_id": open_id,
            "terms_hash": terms["document_hash"],
            "kind": "open",
            "issued_by": "provider",
            "issued_at": "2027-01-11T08:06:00Z",
            "service": "site_audit",
            "extensions": {},
        },
        "2027-01-11T08:06:01Z",
    )

    delivery = {
        "salt": test_salt("delivery"),
        "text": "The audit is ready: 4 pages, 4 recommendations. The report is in audit.md.",
        "files": [file_entry(folder, "audit.md", "text/markdown")],
    }
    delivery_hash = osa.document_hash(delivery)
    charge = ledger.register(
        {
            **ledger.header("charge"),
            "charge_id": charge_id,
            "terms_hash": terms["document_hash"],
            "service": "site_audit",
            "quantity": 1,
            "amount": "15000000",
            "event_hash": open_event["document_hash"],
            "delivery_hash": delivery_hash,
            "issued_at": "2027-01-12T13:40:00Z",
            "extensions": {},
        },
        "2027-01-12T13:40:05Z",
    )
    return ledger, terms, charge, {brief_hash: brief, delivery_hash: delivery}


def single_job() -> tuple[pathlib.Path, dict]:
    """One job: the client accepts the charge."""
    folder = EXAMPLES / "single-job"
    ledger, terms, charge, manifests = audit_job(
        folder,
        "0f4d2c5e-8a1b-4c7d-9e3f-6b2a1d0c9e8f",
        "5b0e7c1a-3d2f-4a6b-8c9d-1e2f3a4b5c6d",
        "c7a1f0e2-9b3d-4e5f-a1b2-c3d4e5f6a7b8",
    )
    ledger.register(
        {
            **ledger.header("event"),
            "event_id": "e2d3c4b5-a697-4887-b6a5-d4c3b2a1f0e9",
            "terms_hash": terms["document_hash"],
            "kind": "accept",
            "issued_by": "client",
            "issued_at": "2027-01-13T07:15:00Z",
            "charge_hash": charge["document_hash"],
            "extensions": {},
        },
        "2027-01-13T07:15:02Z",
    )
    return folder, {"records": ledger.records, "manifests": manifests}


def silent_acceptance() -> tuple[pathlib.Path, dict]:
    """The same job, but the client does not answer: the registry registers a `silence` record."""
    folder = EXAMPLES / "silent-acceptance"
    ledger, terms, charge, manifests = audit_job(
        folder,
        "3a9c1e7b-2d4f-4b6a-9c8e-5f1a2b3c4d5e",
        "8e2b4d6f-1a3c-4e5a-b7c9-d1e3f5a7b9c1",
        "a4c6e8f0-2b4d-4f6a-8c0e-1a3b5c7d9e0f",
    )
    ledger.register(
        {
            **ledger.header("event"),
            "event_id": "d6f8a0b2-4c6e-4a8c-9e1f-3b5d7f9a1c3e",
            "terms_hash": terms["document_hash"],
            "kind": "silence",
            "issued_by": "registry",
            "issued_at": "2027-01-15T13:40:05Z",
            "charge_hash": charge["document_hash"],
            "extensions": {},
        },
        "2027-01-15T13:40:05Z",
    )
    return folder, {"records": ledger.records, "manifests": manifests}


def attested_client() -> tuple[pathlib.Path, dict]:
    """The job of the first example, but the client has no key: the registry is its attester."""
    folder = EXAMPLES / "attested-client"
    ledger, terms, charge, manifests = audit_job(
        folder,
        "6c2e8a4f-0b1d-4c3e-9a5f-7d8e9f0a1b2c",
        "1f3a5c7e-9b2d-4f6a-8c0e-2a4c6e8f0b1d",
        "9d7b5f3a-1c2e-4a6c-8e0f-b2d4f6a8c0e2",
        {"client": "registry"},
    )
    ledger.register(
        {
            **ledger.header("event"),
            "event_id": "4b6d8f0a-2c4e-4a6c-8e1f-3a5c7e9b1d2f",
            "terms_hash": terms["document_hash"],
            "kind": "accept",
            "issued_by": "client",
            "issued_at": "2027-01-13T07:15:00Z",
            "charge_hash": charge["document_hash"],
            "extensions": {},
        },
        "2027-01-13T07:15:02Z",
    )
    return folder, {"records": ledger.records, "manifests": manifests, "evidence": ledger.evidence}


def main() -> None:
    for build in (single_job, silent_acceptance, attested_client):
        folder, output = build()
        (folder / "records.json").write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(folder.name)
        for position, record in enumerate(output["records"], start=1):
            document = record["document"]
            name = document.get("kind") or document["type"]
            print(f"  {position}  {name:8}{record['document_hash']}")


if __name__ == "__main__":
    main()
