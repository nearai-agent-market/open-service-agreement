#!/usr/bin/env python3
import hashlib
import json
import pathlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import osa

EXAMPLE = pathlib.Path(__file__).resolve().parent.parent / "examples" / "single-job"
SEED = "osa-0.1-example"
AGREEMENT_ID = "0f4d2c5e-8a1b-4c7d-9e3f-6b2a1d0c9e8f"


def test_key(name: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"{SEED}/key/{name}".encode()).digest())


def test_salt(name: str) -> str:
    return hashlib.sha256(f"{SEED}/salt/{name}".encode()).hexdigest()[:32]


def file_entry(name: str, media_type: str) -> dict:
    data = (EXAMPLE / "files" / name).read_bytes()
    return {"name": name, "media_type": media_type, "size": len(data), "hash": osa.sha256_hex(data)}


KEYS = {name: test_key(name) for name in ("client", "provider", "registry")}


def record(document: dict, roles: list[str], registered_at: str) -> dict:
    doc_hash = osa.document_hash(document)
    return {
        "document": document,
        "hash": doc_hash,
        "signatures": [{"role": role, "signature": osa.sign_hash(KEYS[role], doc_hash)} for role in roles],
        "registration": {
            "registered_at": registered_at,
            "signature": osa.sign_hash(KEYS["registry"], osa.registration_hash(doc_hash, registered_at)),
        },
    }


def header(doc_type: str) -> dict:
    return {"spec": "osa", "spec_version": "0.1", "type": doc_type, "agreement_id": AGREEMENT_ID}


brief = {
    "salt": test_salt("brief"),
    "title": "Site audit of example.com",
    "text": "Audit the pages listed in pages.csv. For each page, say whether it is indexed and what to fix.",
    "files": [file_entry("pages.csv", "text/csv")],
}
brief_hash = osa.document_hash(brief)

terms = record(
    {
        **header("terms"),
        "version": 1,
        "offer_expires_at": "2027-01-12T08:00:00Z",
        "effective_at": "2027-01-11T08:00:00Z",
        "parties": {
            "client": {"id": "registry.example/users/alice", "public_key": osa.public_key_text(KEYS["client"])},
            "provider": {"id": "registry.example/agents/auditor", "public_key": osa.public_key_text(KEYS["provider"])},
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
        "registry": {"id": "registry.example", "public_key": osa.public_key_text(KEYS["registry"])},
        "extensions": {},
    },
    ["client", "provider"],
    "2027-01-11T07:50:03Z",
)

open_event = record(
    {
        **header("event"),
        "event_id": "5b0e7c1a-3d2f-4a6b-8c9d-1e2f3a4b5c6d",
        "terms_hash": terms["hash"],
        "kind": "open",
        "issued_by": "provider",
        "issued_at": "2027-01-11T08:06:00Z",
        "service": "site_audit",
        "extensions": {},
    },
    ["provider"],
    "2027-01-11T08:06:01Z",
)

delivery = {
    "salt": test_salt("delivery"),
    "text": "The audit is ready: 4 pages, 4 recommendations. The report is in audit.md.",
    "files": [file_entry("audit.md", "text/markdown")],
}
delivery_hash = osa.document_hash(delivery)

charge = record(
    {
        **header("charge"),
        "charge_id": "c7a1f0e2-9b3d-4e5f-a1b2-c3d4e5f6a7b8",
        "terms_hash": terms["hash"],
        "service": "site_audit",
        "quantity": 1,
        "amount": "15000000",
        "event_hash": open_event["hash"],
        "delivery_hash": delivery_hash,
        "issued_at": "2027-01-12T13:40:00Z",
        "extensions": {},
    },
    ["provider"],
    "2027-01-12T13:40:05Z",
)

accept_event = record(
    {
        **header("event"),
        "event_id": "e2d3c4b5-a697-4887-b6a5-d4c3b2a1f0e9",
        "terms_hash": terms["hash"],
        "kind": "accept",
        "issued_by": "client",
        "issued_at": "2027-01-13T07:15:00Z",
        "charge_hash": charge["hash"],
        "extensions": {},
    },
    ["client"],
    "2027-01-13T07:15:02Z",
)

output = {
    "records": [terms, open_event, charge, accept_event],
    "manifests": {brief_hash: brief, delivery_hash: delivery},
}
(EXAMPLE / "records.json").write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
for name, item in (("terms", terms), ("open", open_event), ("charge", charge), ("accept", accept_event)):
    print(f"{name:7}{item['hash']}")
