#!/usr/bin/env python3
import json
import pathlib
import sys

from jsonschema import Draft202012Validator

import osa

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA = json.loads((ROOT / "schema" / "osa-0.1.schema.json").read_text(encoding="utf-8"))
REQUIRED_SIGNERS = {"terms": ["client", "provider"], "charge": ["provider"]}


class Failure(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Failure(message)


def validate(instance, definition: str) -> None:
    schema = {"$schema": SCHEMA["$schema"], "$ref": f"#/$defs/{definition}", "$defs": SCHEMA["$defs"]}
    errors = sorted(Draft202012Validator(schema).iter_errors(instance), key=lambda error: list(error.path))
    require(not errors, "; ".join(f"{'/'.join(map(str, e.path)) or '$'}: {e.message}" for e in errors[:3]))


def public_key_of(role: str, terms: dict) -> str:
    if role == "arbiter":
        require("dispute" in terms, "the Terms name no arbiter")
        return terms["dispute"]["arbiter"]["public_key"]
    return terms["parties"][role]["public_key"]


def rate_of(terms: dict, service: str) -> dict:
    rates = [rate for rate in terms["rates"] if rate["service"] == service]
    require(len(rates) == 1, f"the Terms have no service {service!r}")
    return rates[0]


def check_charge(charge: dict, terms: dict, records: dict, charged_so_far: int) -> None:
    rate = rate_of(terms, charge["service"])
    amount, quantity = int(charge["amount"]), charge["quantity"]
    if "fixed_price" in rate:
        require(amount == quantity * int(rate["fixed_price"]), "the amount is not quantity x fixed_price")
    else:
        require(amount <= quantity * int(rate["max_price"]), "the amount is above quantity x max_price")
    for limits in (rate.get("limits", {}), terms["limits"]):
        if "charge_cap" in limits:
            require(amount <= int(limits["charge_cap"]), "the amount is above charge_cap")
    if "total_cap" in terms["limits"]:
        require(charged_so_far + amount <= int(terms["limits"]["total_cap"]), "the charge goes over total_cap")
    if "event_hash" in charge:
        opened = records.get(charge["event_hash"], {}).get("document", {})
        require(opened.get("kind") == "open", "event_hash does not name an open event")
        require(opened["service"] == charge["service"], "the open event is for another service")
        require(opened["terms_hash"] == charge["terms_hash"], "the open event is under another Terms version")


def check_example(folder: pathlib.Path) -> int:
    data = json.loads((folder / "records.json").read_text(encoding="utf-8"))
    records, terms_by_hash, charged, last_registered_at = {}, {}, 0, ""
    for index, record in enumerate(data["records"], start=1):
        validate(record, "record")
        document = record["document"]
        doc_hash = osa.document_hash(document)
        require(record["hash"] == doc_hash, f"record {index}: the hash does not match the document")

        if document["type"] == "terms":
            terms = document
        else:
            require(document["terms_hash"] in terms_by_hash, f"record {index}: terms_hash names no registered Terms")
            terms = terms_by_hash[document["terms_hash"]]
            require(document["agreement_id"] == terms["agreement_id"], f"record {index}: another agreement_id")

        signers = REQUIRED_SIGNERS.get(document["type"]) or [document["issued_by"]]
        signed = {item["role"]: item["signature"] for item in record["signatures"]}
        require(sorted(signed) == sorted(signers), f"record {index}: the signers must be {signers}")
        for role, signature in signed.items():
            valid = osa.signature_is_valid(public_key_of(role, terms), signature, doc_hash)
            require(valid, f"record {index}: the {role} signature is not valid")

        registration = record.get("registration")
        require(registration is not None, f"record {index}: not registered")
        receipt_hash = osa.registration_hash(doc_hash, registration["registered_at"])
        valid = osa.signature_is_valid(terms["registry"]["public_key"], registration["signature"], receipt_hash)
        require(valid, f"record {index}: the registry signature is not valid")
        require(registration["registered_at"] >= last_registered_at, f"record {index}: registered out of order")
        last_registered_at = registration["registered_at"]

        for name in ("charge_hash", "event_hash"):
            if name in document:
                target = records.get(document[name])
                require(target is not None, f"record {index}: {name} names no registered document")
                require(target["document"]["terms_hash"] == document["terms_hash"], f"record {index}: {name} is under another Terms version")
        if document["type"] == "charge":
            check_charge(document, terms, records, charged)
            charged += int(document["amount"])
        if document["type"] == "terms":
            terms_by_hash[doc_hash] = document
        records[doc_hash] = record

    named = {
        document[name]
        for document in (record["document"] for record in data["records"])
        for name in ("brief_hash", "delivery_hash", "body_hash")
        if name in document
    }
    for manifest_hash, manifest in data["manifests"].items():
        validate(manifest, "manifest")
        require(osa.document_hash(manifest) == manifest_hash, f"manifest {manifest_hash[:8]}: the hash does not match")
        require(manifest_hash in named, f"manifest {manifest_hash[:8]}: no document names it")
        for entry in manifest["files"]:
            content = (folder / "files" / entry["name"]).read_bytes()
            require(len(content) == entry["size"], f"file {entry['name']}: the size does not match")
            require(osa.sha256_hex(content) == entry["hash"], f"file {entry['name']}: the hash does not match")
    return len(data["records"])


def main() -> int:
    folders = [pathlib.Path(arg) for arg in sys.argv[1:]] or sorted(p.parent for p in (ROOT / "examples").glob("*/records.json"))
    failed = False
    for folder in folders:
        try:
            count = check_example(folder)
            print(f"ok    {folder.name}: {count} records")
        except Failure as failure:
            failed = True
            print(f"FAIL  {folder.name}: {failure}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
