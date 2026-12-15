#!/usr/bin/env python3
"""Check the records of one agreement against the OSA 0.1 working draft.

The script reads `records.json` of each example folder, registers the records one by one as a
registry does, and stops at the first record that the specification refuses. The list `records`
must be in the order of the chain of registrations: the registration of each record names the
registration of the record before it.

It knows the methods `ed25519`, `attested` and `nep413`. It refuses Terms that name a method of a
layer, because it cannot check a proof of such a method.

It does not check these things:
- that a `scheduled_at` is an occurrence of the `schedule_rrule` of its service;
- that a `late` record exists for a scheduled unit that never got an `open` event;
- an event about a statement in mode `statement` (open issue 5 of the specification).
"""
import dataclasses
import datetime
import json
import pathlib
import re
import sys
import zoneinfo
from collections.abc import Callable

from jsonschema import Draft202012Validator

import osa

ROOT = pathlib.Path(__file__).resolve().parent.parent
SIGNERS = {"terms": ["client", "provider"], "charge": ["provider"]}
REGISTRY_KINDS = ("silence", "no_decision", "late", "dormant")
LIVE_STATES = ("pending", "accepted", "contested", "decided")
MOMENT_MEMBERS = ("offer_expires_at", "effective_at", "starts_at", "ends_at", "scheduled_at", "issued_at", "registered_at", "approved_at")
BAD_INPUT = (ValueError, KeyError, TypeError, OverflowError, RecursionError)
# With the method `nep413` in Terms, the `id` of the registry is in a text that a wallet shows and signs (methods/nep413.md).
NEP413_REGISTRY_ID = re.compile("[!-~]{1,128}")


class Failure(Exception):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Failure(message)


def python_schema(node):
    """Return a copy of the schema for the Python validator.

    In the dialect of JSON Schema, `$` is the end of the text. Python also accepts `$` before a
    line break at the end. `\\Z` is the end of the text only.
    """
    if isinstance(node, list):
        return [python_schema(item) for item in node]
    if not isinstance(node, dict):
        return node
    copy = {}
    for name, value in node.items():
        if name == "pattern" and isinstance(value, str) and value.endswith("$") and not value.endswith("\\$"):
            copy[name] = value[:-1] + "\\Z"
        else:
            copy[name] = python_schema(value)
    return copy


SCHEMA = python_schema(json.loads((ROOT / "schema" / "osa-0.1.schema.json").read_text(encoding="utf-8")))
VALIDATORS: dict[str, Draft202012Validator] = {}


def validate(instance, definition: str) -> None:
    if definition not in VALIDATORS:
        schema = {"$schema": SCHEMA["$schema"], "$ref": f"#/$defs/{definition}", "$defs": SCHEMA["$defs"]}
        VALIDATORS[definition] = Draft202012Validator(schema)
    errors = sorted(VALIDATORS[definition].iter_errors(instance), key=lambda error: list(map(str, error.path)))
    require(not errors, "; ".join(f"{'/'.join(map(str, e.path)) or '$'}: {e.message}" for e in errors[:3]))


def load_json(path: pathlib.Path):
    """Read JSON and refuse what the JSON profile of section 2.2 refuses at the level of the text."""

    def members(pairs):
        result = {}
        for name, value in pairs:
            require(name not in result, f"the member {name!r} is written two times in one object")
            result[name] = value
        return result

    def not_an_integer(text):
        raise Failure(f"the number {text} is not written as an integer")

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=members, parse_float=not_an_integer, parse_constant=not_an_integer)


def check_moments(node) -> None:
    """The schema checks the form of a moment. This checks that it is a date of the calendar."""
    if isinstance(node, list):
        for item in node:
            check_moments(item)
    elif isinstance(node, dict):
        for name, value in node.items():
            if name in MOMENT_MEMBERS and isinstance(value, str):
                try:
                    osa.parse_moment(value)
                except ValueError:
                    raise Failure(f"{name}: {value!r} is not a moment of the calendar") from None
            elif name != "extensions":
                check_moments(value)


def rate_of(terms: dict, service: str) -> dict:
    rates = [rate for rate in terms["rates"] if rate["service"] == service]
    require(len(rates) == 1, f"the Terms have no service {service!r}")
    return rates[0]


@dataclasses.dataclass(frozen=True)
class Method:
    """The checks of one method that has a proof of its own (section 3.2.1).

    `check_holder` gets the object of a role, or of an attester, in Terms. It raises ValueError when
    the object breaks a rule of the method. `proof_is_valid` gets that object, a proof, the purpose
    of the proof (`document`, `registration` or `attestation`), the hash in hex, and the Terms
    that have the object. `check_terms` gets Terms in which a role or an attester has the method.
    It raises ValueError when a different member of those Terms breaks a rule of the method.

    The method `attested` is not such a method: its check is the check of the proof of the attester
    (`Agreement.proof_is_valid`).
    """

    check_holder: Callable[[dict], None]
    proof_is_valid: Callable[[dict, dict, str, str, dict], bool]
    check_terms: Callable[[dict], None] = lambda terms: None


def check_key(holder: dict) -> None:
    """The key rule (methods/ed25519.md) for the key of a role. The methods `ed25519` and `nep413` have this rule."""
    try:
        osa.check_public_key(holder["key"])
    except ValueError as error:
        raise ValueError(f"key: {error}") from None


def ed25519_proof_is_valid(holder: dict, proof: dict, purpose: str, hex_hash: str, terms: dict) -> bool:
    """The check of the method `ed25519` (methods/ed25519.md): the members of the proof, then the signature of the marker and the hash."""
    validate(proof, "ed25519_proof")
    return osa.signature_is_valid(holder["key"], proof["signature"], osa.signed_message(osa.MARKERS[purpose], hex_hash))


def nep413_proof_is_valid(holder: dict, proof: dict, purpose: str, hex_hash: str, terms: dict) -> bool:
    """The check of the method `nep413` (methods/nep413.md): the members of the proof, then the signature of the bytes of NEP-413 for the purpose and the hash."""
    validate(proof, "nep413_proof")
    signed = osa.nep413_proof_bytes(purpose, hex_hash, terms["registry"]["id"], proof.get("callback_url"))
    return osa.signature_is_valid(holder["key"], proof["signature"], signed)


def check_nep413_terms(terms: dict) -> None:
    """The rule of the method `nep413` for the `id` of the registry (methods/nep413.md). The `id` is in the recipient of each message."""
    if not NEP413_REGISTRY_ID.fullmatch(terms["registry"]["id"]):
        raise ValueError("registry.id: the id is not 1 to 128 visible ASCII characters")


ED25519 = Method(check_key, ed25519_proof_is_valid)
NEP413 = Method(check_key, nep413_proof_is_valid, check_nep413_terms)


def role_holder(role: str, terms: dict) -> dict:
    """The object of a role in the Terms. It has the method of the role and the members of that method."""
    if role == "registry":
        return terms["registry"]
    if role == "arbiter":
        require("dispute" in terms, "the Terms name no arbiter")
        return terms["dispute"]["arbiter"]
    return terms["parties"][role]


def scheduled_moment(terms: dict, scheduled_at: str) -> datetime.datetime:
    """A scheduled unit is at or after `term.starts_at` and before `term.ends_at` (5.4.1)."""
    moment, term = osa.parse_moment(scheduled_at), terms["term"]
    in_term = moment >= osa.parse_moment(term["starts_at"]) and ("ends_at" not in term or moment < osa.parse_moment(term["ends_at"]))
    require(in_term, "scheduled_at is not in the term of the agreement")
    return moment


@dataclasses.dataclass
class Version:
    hash: str
    document: dict
    effective: datetime.datetime


@dataclasses.dataclass
class Opened:
    """A registered `open` event. `unit` is the unit of work that it starts."""

    hash: str
    document: dict
    terms: dict
    rate: dict
    unit: tuple
    deadline: datetime.datetime | None
    statement: tuple | None
    cancelled: bool = False


@dataclasses.dataclass
class Charge:
    hash: str
    document: dict
    opened: Opened
    registered: datetime.datetime
    amount: int
    acceptance_deadline: datetime.datetime | None
    state: str = "pending"
    awarded: int = 0
    rejected_by_silence: bool = False
    contest: str | None = None

    @property
    def counted(self) -> int:
        """The counted amount of section 8.2."""
        if self.state == "decided":
            return self.awarded
        return self.amount if self.state in ("pending", "accepted", "contested") else 0


@dataclasses.dataclass
class Contest:
    hash: str
    author: str
    charge: Charge
    response_deadline: datetime.datetime
    decision_deadline: datetime.datetime
    answered: bool = False


class Agreement:
    """The state of one agreement, computed from its records in the order of registration."""

    def __init__(self, methods: dict[str, Method] | None = None) -> None:
        self.methods = {"ed25519": ED25519, "nep413": NEP413, **(methods or {})}
        self.agreement_id = None
        self.versions: list[Version] = []
        self.documents: dict[str, dict] = {}
        self.opens: dict[str, Opened] = {}
        self.charges: dict[str, Charge] = {}
        self.contests: dict[str, Contest] = {}
        self.late: set[tuple] = set()
        self.ids: set = set()
        self.last_registered = None
        self.registrations: list[str] = []
        self.dormancy_from = None
        self.dormant = False
        self.ended_at = None

    # Terms versions and time

    def version_by_hash(self, terms_hash: str) -> Version:
        found = [version for version in self.versions if version.hash == terms_hash]
        require(bool(found), "terms_hash names no registered Terms version of this agreement")
        return found[0]

    def version_in_force(self, moment) -> Version | None:
        """The registered version with the latest `effective_at` that is not after the moment (5.9)."""
        versions = [version for version in self.versions if version.effective <= moment]
        return max(versions, key=lambda version: (version.effective, version.document["version"]), default=None)

    def require_in_force(self, document: dict, moment) -> None:
        version = self.version_in_force(moment)
        require(version is not None, "no Terms version is in force at the registration")
        require(version.hash == document["terms_hash"], "terms_hash is not the version in force at the registration")

    def has_ended(self, moment) -> bool:
        version = self.version_in_force(moment) or self.versions[0]
        ends_at = version.document["term"].get("ends_at")
        if ends_at is not None and moment >= osa.parse_moment(ends_at):
            return True
        return self.ended_at is not None and moment >= self.ended_at

    def dormancy_deadline(self):
        if self.dormant:
            return None
        version = self.version_in_force(self.dormancy_from) or self.versions[0]
        term = version.document["term"]
        return osa.add_period(self.dormancy_from, term["dormancy_period"], term["timezone"])

    # Units of work

    def opens_of(self, unit: tuple) -> list[Opened]:
        return [opened for opened in self.opens.values() if opened.unit == unit]

    def charges_of(self, unit: tuple) -> list[Charge]:
        return [charge for charge in self.charges.values() if charge.opened.unit == unit]

    def due(self, moment) -> list:
        """The records of the registry that are due at the moment (7.5), with the earliest deadline first."""
        items = []
        for charge in self.charges.values():
            if charge.state == "pending" and charge.acceptance_deadline is not None and charge.acceptance_deadline <= moment:
                items.append((charge.acceptance_deadline, "silence"))
            if charge.state == "contested":
                contest = self.contests[charge.contest]
                if contest.decision_deadline <= moment:
                    items.append((contest.decision_deadline, "no_decision"))
        for opened in self.opens.values():
            waits = opened.deadline is not None and not opened.cancelled and opened.unit not in self.late
            if waits and opened.deadline <= moment and not self.charges_of(opened.unit) and not self.has_ended(opened.deadline):
                items.append((opened.deadline, "late"))
        dormancy = self.dormancy_deadline()
        if dormancy is not None and dormancy <= moment and not self.has_ended(dormancy):
            items.append((dormancy, "dormant"))
        return sorted(items)

    # One record

    def register(self, record: dict) -> None:
        document = record.get("document") if isinstance(record, dict) else None
        known = isinstance(document, dict) and document.get("type") in ("terms", "charge", "event")
        require(known, "the record has no document of the type terms, charge or event")
        validate(document, document["type"])
        validate(record, "record")
        check_moments(record)
        doc_hash = osa.document_hash(document)
        require(record["document_hash"] == doc_hash, "document_hash does not match the document")
        require(doc_hash not in self.documents, "the document is registered two times")

        registration = record.get("registration")
        require(registration is not None, "the record has no registration")
        previous = registration.get("previous_hash")
        if not self.registrations:
            require(previous is None, "the first record of an agreement has no previous_hash in its registration")
        else:
            require(previous is not None, "the registration has no previous_hash, and only the first record of an agreement has none")
            if previous != self.registrations[-1]:
                known = previous in self.registrations
                require(not known, "previous_hash names a record that a different record follows already")
                raise Failure("previous_hash does not name the registration of the record before")
        registration_hash = osa.registration_hash(doc_hash, record["signatures"], registration["registered_at"], previous)
        require(registration["hash"] == registration_hash, "the hash of the registration does not match the registration")
        moment = osa.parse_moment(registration["registered_at"])
        require(self.last_registered is None or moment >= self.last_registered, "registered_at is earlier than in the record before")

        if document["type"] == "terms":
            terms = self.check_terms(document)
        else:
            require(bool(self.versions), "the first record of an agreement is Terms version 1")
            require(document["agreement_id"] == self.agreement_id, "the document is of another agreement")
            terms = self.version_by_hash(document["terms_hash"]).document

        signers = SIGNERS.get(document["type"]) or [document["issued_by"]]
        roles = [item["role"] for item in record["signatures"]]
        require(sorted(roles) == sorted(signers), f"the signers must be {signers}, one time each")
        for item in record["signatures"]:
            self.check_proof(item["role"], item["role"], terms, item["proof"], "document", doc_hash)
        self.check_proof("registration", "registry", terms, registration["proof"], "registration", registration_hash)

        if document["type"] == "terms":
            self.register_terms(document, doc_hash, moment)
        else:
            key = (document["type"], document.get("charge_id") or document.get("event_id"))
            require(key not in self.ids, f"the id {key[1]} is registered already")
            self.ids.add(key)
        if document["type"] != "event" or document["kind"] not in REGISTRY_KINDS:
            due = self.due(moment)
            if due:
                since = osa.format_moment(due[0][0])
                raise Failure(f"a {due[0][1]} record of the registry is due since {since} and must come before this document")
        if document["type"] == "charge":
            self.register_charge(document, doc_hash, moment)
        elif document["type"] == "event":
            self.register_event(document, doc_hash, moment)
        self.documents[doc_hash] = document
        self.last_registered = moment
        self.registrations.append(registration_hash)

    def check_proof(self, name: str, role: str, terms: dict, proof: dict, purpose: str, hex_hash: str) -> None:
        """Check one proof of a role by the method of that role in the Terms. `name` is the name of the proof in a message."""
        try:
            valid = self.proof_is_valid(role, role_holder(role, terms), proof, purpose, hex_hash, terms)
        except Failure as failure:
            raise Failure(f"the {name} proof: {failure}") from None
        require(valid, f"the {name} proof is not valid")

    def proof_is_valid(self, role: str, holder: dict, proof: dict, purpose: str, hex_hash: str, terms: dict) -> bool:
        """Check a proof by the method of its holder.

        With the method `attested`, the proof has the proof of the attester for the attestation
        hash (methods/attested.md). The schema lets only a role that signs documents have that method.
        """
        if holder["method"] != "attested":
            return self.methods[holder["method"]].proof_is_valid(holder, proof, purpose, hex_hash, terms)
        validate(proof, "attested_proof")
        attestation_hash = osa.attestation_hash(hex_hash, proof["evidence_hash"], role)
        try:
            return self.proof_is_valid(role, holder["attester"], proof["attester_proof"], "attestation", attestation_hash, terms)
        except Failure as failure:
            raise Failure(f"attester_proof: {failure}") from None

    def check_holder(self, name: str, holder: dict, terms: dict) -> None:
        """Check the object of a role, or of an attester, by the rules of its method. `terms` are the Terms that have the object."""
        if holder["method"] == "attested":
            self.check_holder(f"{name}.attester", holder["attester"], terms)
            return
        method = self.methods.get(holder["method"])
        require(method is not None, f"{name}.method: the script cannot check the method {holder['method']}")
        try:
            method.check_holder(holder)
        except ValueError as error:
            raise Failure(f"{name}.{error}") from None
        try:
            method.check_terms(terms)
        except ValueError as error:
            raise Failure(f"{error}, and {name} has the method {holder['method']}") from None

    # Terms

    def check_terms(self, document: dict) -> dict:
        """The checks of Terms that are necessary before the proofs are checked."""
        if not self.versions:
            require(document["version"] == 1, "the first record of an agreement is Terms version 1")
        else:
            require(document["agreement_id"] == self.agreement_id, "the document is of another agreement")
            first = self.versions[0].document
            for name in ("parties", "asset", "registry"):
                require(document[name] == first[name], f"{name} must be the same in every version")
        holders = {
            "parties.client": document["parties"]["client"],
            "parties.provider": document["parties"]["provider"],
            "registry": document["registry"],
        }
        if "dispute" in document:
            holders["dispute.arbiter"] = document["dispute"]["arbiter"]
        for name, holder in holders.items():
            self.check_holder(name, holder, document)
        try:
            zoneinfo.ZoneInfo(document["term"]["timezone"])
        except (zoneinfo.ZoneInfoNotFoundError, ValueError):
            raise Failure("term.timezone is not a name of the time zone database") from None
        services = [rate["service"] for rate in document["rates"]]
        require(len(set(services)) == len(services), "a service name is used two times")
        return document

    def register_terms(self, document: dict, doc_hash: str, moment) -> None:
        effective = osa.parse_moment(document["effective_at"])
        starts_at = osa.parse_moment(document["term"]["starts_at"])
        require(moment <= osa.parse_moment(document["offer_expires_at"]), "registered after offer_expires_at")
        require(moment <= effective, "registered after effective_at")
        if not self.versions:
            self.agreement_id = document["agreement_id"]
            self.dormancy_from = starts_at
            require(effective == starts_at, "in version 1, effective_at must equal term.starts_at")
        else:
            base = self.version_in_force(moment) or self.versions[0]
            require(document["version"] == base.document["version"] + 1, "the version is not one more than the version in force")
            require(document["previous_hash"] == base.hash, "previous_hash is not the hash of the version in force")
            require(all(v.document["version"] != document["version"] for v in self.versions), "this version is registered already")
            require(effective >= starts_at, "effective_at is before term.starts_at")
        self.versions.append(Version(doc_hash, document, effective))

    # Charge

    def register_charge(self, document: dict, doc_hash: str, moment) -> None:
        opened = self.opens.get(document["event_hash"])
        require(opened is not None, "event_hash does not name a registered open event")
        require(opened.document["service"] == document["service"], "the open event is for another service")
        require(opened.document["terms_hash"] == document["terms_hash"], "terms_hash is not the one of the open event")
        require(not opened.cancelled, "the open event is cancelled")
        require(not self.has_ended(moment), "the agreement has ended")
        terms, rate, service = opened.terms, opened.rate, document["service"]
        timezone = terms["term"]["timezone"]
        amount, quantity = int(document["amount"]), document["quantity"]

        if "fixed_price" in rate:
            require(amount == quantity * int(rate["fixed_price"]), "the amount is not quantity x fixed_price")
        else:
            require(amount <= quantity * int(rate["max_price"]), "the amount is above quantity x max_price")
        scopes = [("the service", rate.get("limits", {}), service), ("the agreement", terms["limits"], None)]
        for name, limits, _ in scopes:
            if "charge_cap" in limits:
                require(amount <= int(limits["charge_cap"]), f"the amount is above the charge_cap of {name}")
        has_charge_cap = any("charge_cap" in limits for _, limits, _ in scopes)
        require(has_charge_cap or quantity == 1, "quantity must be 1 when no charge_cap applies")

        if opened.statement is None:
            live = [charge.state for charge in self.charges_of(opened.unit) if charge.state in LIVE_STATES]
            require(not live, f"the unit has a charge already, and that charge is {live[0] if live else ''}")
        else:
            start, end = opened.statement
            require(start <= moment < end, "registered outside the statement period of the open event")

        starts_at = osa.parse_moment(terms["term"]["starts_at"])
        for name, limits, only_service in scopes:
            earlier = [c for c in self.charges.values() if only_service is None or c.document["service"] == only_service]
            for cap in limits.get("period_caps", []):
                start, end = osa.window_of(starts_at, cap["period"], timezone, moment)
                counted = sum(charge.counted for charge in earlier if start <= charge.registered < end)
                require(counted + amount <= int(cap["amount"]), f"the charge goes over a period cap of {name}")
            if "total_cap" in limits:
                counted = sum(charge.counted for charge in earlier)
                require(counted + amount <= int(limits["total_cap"]), f"the charge goes over the total_cap of {name}")

        settle = rate["settle"]
        deadline = osa.add_period(moment, settle["acceptance_period"], timezone) if settle["mode"] == "acceptance" else None
        self.charges[doc_hash] = Charge(doc_hash, document, opened, moment, amount, deadline)
        self.dormancy_from = moment

    # Event

    def charge_of(self, document: dict) -> Charge:
        require("charge_hash" in document, "this tool cannot check an event about a statement (open issue 5)")
        return self.charges[document["charge_hash"]]

    def register_event(self, document: dict, doc_hash: str, moment) -> None:
        kind = document["kind"]
        if "charge_hash" in document:
            charge = self.charges.get(document["charge_hash"])
            require(charge is not None, "charge_hash does not name a registered charge")
            require(charge.document["terms_hash"] == document["terms_hash"], "terms_hash is not the one of the charge")
        elif "event_hash" in document:
            target = self.documents.get(document["event_hash"])
            require(target is not None and target["type"] == "event", "event_hash does not name a registered event")
            require(target["terms_hash"] == document["terms_hash"], "terms_hash is not the one of the event")
        else:
            self.require_in_force(document, moment)
        if kind in REGISTRY_KINDS:
            self.register_registry_record(document, moment)
        else:
            getattr(self, f"event_{kind}")(document, doc_hash, moment)

    def event_open(self, document: dict, doc_hash: str, moment) -> None:
        require(not self.has_ended(moment), "the agreement has ended")
        terms = self.version_by_hash(document["terms_hash"]).document
        service, timezone = document["service"], terms["term"]["timezone"]
        rate = rate_of(terms, service)
        unit, start = ("open", doc_hash), moment
        if "schedule_rrule" in rate:
            require("scheduled_at" in document, "the service has a schedule, so the open event must have scheduled_at")
            start = scheduled_moment(terms, document["scheduled_at"])
            require(moment >= start, "registered before the scheduled moment")
            unit = ("scheduled", service, document["scheduled_at"])
            require(all(opened.cancelled for opened in self.opens_of(unit)), "the scheduled unit has an open event already")
        else:
            require("scheduled_at" not in document, "the service has no schedule, so the open event must not have scheduled_at")
        deadline = osa.add_period(start, rate["delivery_period"], timezone) if "delivery_period" in rate else None
        statement = None
        if rate["settle"]["mode"] == "statement":
            statement = self.statement_period(terms, rate, moment)
            same = [o for o in self.opens.values() if o.document["service"] == service and o.statement == statement and not o.cancelled]
            require(not same, "the service has an open event in this statement period already")
        if deadline is not None and moment >= deadline and not self.charges_of(unit):
            since = osa.format_moment(deadline)
            require(unit in self.late, f"a late record of the registry is due since {since} and must come before this document")
        self.opens[doc_hash] = Opened(doc_hash, document, terms, rate, unit, deadline, statement)

    @staticmethod
    def statement_period(terms: dict, rate: dict, moment) -> tuple:
        """The statement period that contains the moment (5.4.2)."""
        term = terms["term"]
        starts_at = osa.parse_moment(term["starts_at"])
        if "statement_period" not in rate["settle"]:
            return starts_at, osa.parse_moment(term["ends_at"])
        return osa.window_of(starts_at, rate["settle"]["statement_period"], term["timezone"], moment)

    def answerable_charge(self, document: dict, moment) -> Charge:
        charge = self.charge_of(document)
        require(charge.state == "pending", f"the charge is {charge.state}, not pending")
        require(charge.acceptance_deadline is not None, "this tool cannot check an answer to a charge in mode statement (open issue 5)")
        require(moment < charge.acceptance_deadline, "registered at or after the acceptance deadline")
        return charge

    def start_dispute(self, charge: Charge, author: str, doc_hash: str, moment) -> None:
        terms = charge.opened.terms
        dispute, timezone = terms["dispute"], terms["term"]["timezone"]
        response_deadline = osa.add_period(moment, dispute["response_period"], timezone)
        decision_deadline = osa.add_period(response_deadline, dispute["decision_period"], timezone)
        self.contests[doc_hash] = Contest(doc_hash, author, charge, response_deadline, decision_deadline)
        charge.state, charge.contest = "contested", doc_hash

    def event_accept(self, document: dict, doc_hash: str, moment) -> None:
        self.answerable_charge(document, moment).state = "accepted"

    def event_contest(self, document: dict, doc_hash: str, moment) -> None:
        if document["issued_by"] == "client":
            charge = self.answerable_charge(document, moment)
            if "dispute" in charge.opened.terms:
                self.start_dispute(charge, "client", doc_hash, moment)
            else:
                charge.state = "rejected"
            return
        charge = self.charge_of(document)
        by_silence = charge.state == "rejected" and charge.rejected_by_silence
        require(by_silence, "the provider can contest only a charge that was rejected by silence")
        if "dispute" in charge.opened.terms:
            self.start_dispute(charge, "provider", doc_hash, moment)

    def open_dispute(self, document: dict) -> Contest:
        contest = self.contests.get(document["event_hash"])
        require(contest is not None, "event_hash does not name a contest that started a dispute")
        charge = contest.charge
        require(charge.state == "contested" and charge.contest == contest.hash, f"the dispute is closed: the charge is {charge.state}")
        return contest

    def event_decide(self, document: dict, doc_hash: str, moment) -> None:
        contest = self.open_dispute(document)
        awarded = int(document["amount"])
        require(awarded <= contest.charge.amount, "the awarded amount is above the amount of the charge")
        ready = contest.answered or moment >= contest.response_deadline
        require(ready, "the arbiter decides before the answer and before the response deadline")
        require(moment < contest.decision_deadline, "registered at or after the decision deadline")
        contest.charge.state, contest.charge.awarded = "decided", awarded

    def event_cancel(self, document: dict, doc_hash: str, moment) -> None:
        if "charge_hash" in document:
            charge = self.charges[document["charge_hash"]]
            require(charge.state == "pending", f"the charge is {charge.state}, not pending")
            charge.state = "cancelled"
            return
        opened = self.opens.get(document["event_hash"])
        require(opened is not None, "event_hash does not name an open event")
        require(not opened.cancelled, "the open event is cancelled already")
        opened.cancelled = True

    def event_end(self, document: dict, doc_hash: str, moment) -> None:
        term = self.version_by_hash(document["terms_hash"]).document["term"]
        late_unpaid = any(all(charge.state != "accepted" for charge in self.charges_of(unit)) for unit in self.late)
        at_once = document["issued_by"] == "client" and late_unpaid
        ends = moment if at_once else osa.add_period(moment, term["notice_period"], term["timezone"])
        self.ended_at = ends if self.ended_at is None else min(self.ended_at, ends)

    def event_note(self, document: dict, doc_hash: str, moment) -> None:
        """A note has no effect on the state. The answer to a contest lets the arbiter decide (8.5)."""
        contest = self.contests.get(document.get("event_hash"))
        other_party = contest is not None and document["issued_by"] in ("client", "provider") and document["issued_by"] != contest.author
        if other_party and "body_hash" in document and moment < contest.response_deadline:
            contest.answered = True

    # Records of the registry (7.5)

    def late_unit(self, document: dict) -> tuple:
        """The unit that a `late` record names, and the delivery deadline of that unit."""
        if "event_hash" in document:
            opened = self.opens.get(document["event_hash"])
            require(opened is not None, "event_hash does not name an open event")
            require(not opened.cancelled, "the open event is cancelled")
            require(opened.deadline is not None, "the service of the unit has no delivery_period")
            return opened.unit, opened.deadline
        terms = self.version_by_hash(document["terms_hash"]).document
        rate = rate_of(terms, document["service"])
        require("schedule_rrule" in rate, "the service has no schedule")
        require("delivery_period" in rate, "the service of the unit has no delivery_period")
        unit = ("scheduled", document["service"], document["scheduled_at"])
        has_open = any(not opened.cancelled for opened in self.opens_of(unit))
        require(not has_open, "the scheduled unit has an open event, so the late record must name it with event_hash")
        start = scheduled_moment(terms, document["scheduled_at"])
        return unit, osa.add_period(start, rate["delivery_period"], terms["term"]["timezone"])

    def register_registry_record(self, document: dict, moment) -> None:
        kind, charge, contest, unit = document["kind"], None, None, None
        if kind == "silence":
            charge = self.charge_of(document)
            require(charge.state == "pending", f"the charge is {charge.state}, not pending")
            require(charge.acceptance_deadline is not None, "this tool cannot check a silence record in mode statement (open issue 5)")
            deadline, name = charge.acceptance_deadline, "the acceptance deadline"
        elif kind == "no_decision":
            contest = self.open_dispute(document)
            deadline, name = contest.decision_deadline, "the decision deadline"
        elif kind == "late":
            unit, deadline = self.late_unit(document)
            name = "the delivery deadline"
            require(unit not in self.late, "the unit is late already")
            require(not self.charges_of(unit), "a charge for the unit is registered")
            require(not self.has_ended(deadline), "the agreement ended before the delivery deadline")
        else:
            deadline, name = self.dormancy_deadline(), "the end of the dormancy period"
            require(deadline is not None and not self.has_ended(deadline), "the agreement has ended already")
        require(moment >= deadline, f"registered before {name}")
        due = self.due(moment)
        earlier = bool(due) and due[0][0] < deadline
        require(not earlier, f"a {due[0][1] if due else ''} record with an earlier deadline is due first")

        if kind == "silence":
            accepted = charge.opened.rate["settle"]["on_silence"] == "accept"
            charge.state, charge.rejected_by_silence = ("accepted", False) if accepted else ("rejected", True)
        elif kind == "no_decision":
            accepted = contest.charge.opened.terms["dispute"]["on_no_decision"] == "accept"
            contest.charge.state, contest.charge.rejected_by_silence = ("accepted" if accepted else "rejected"), False
        elif kind == "late":
            self.late.add(unit)
        else:
            self.dormant = True
            self.ended_at = moment if self.ended_at is None else min(self.ended_at, moment)


def check_manifests(folder: pathlib.Path, data: dict) -> None:
    named = {
        record["document"][name]
        for record in data["records"]
        for name in ("brief_hash", "delivery_hash", "body_hash")
        if name in record["document"]
    }
    for manifest_hash, manifest in data["manifests"].items():
        short = manifest_hash[:8]
        validate(manifest, "manifest")
        require(osa.document_hash(manifest) == manifest_hash, f"manifest {short}: the hash does not match")
        require(manifest_hash in named, f"manifest {short}: no document names it")
        for entry in manifest["files"]:
            name = entry["name"]
            content = (folder / "files" / name).read_bytes()
            require(len(content) == entry["size"], f"file {name}: the size does not match")
            require(osa.sha256_hex(content) == entry["hash"], f"file {name}: the hash does not match")


def check_evidence(agreement: Agreement, data: dict) -> None:
    """The evidence of the proofs of the method `attested` (methods/attested.md). A file can have it, and no rule asks for it."""
    named: dict[str, list[tuple]] = {}
    for record in data["records"]:
        document = record["document"]
        terms = document if document["type"] == "terms" else agreement.version_by_hash(document["terms_hash"]).document
        for item in record["signatures"]:
            holder = role_holder(item["role"], terms)
            if holder["method"] == "attested":
                named.setdefault(item["proof"]["evidence_hash"], []).append((record["document_hash"], item["role"], holder["id"]))
    for evidence_hash, evidence in data.get("evidence", {}).items():
        short = evidence_hash[:8]
        validate(evidence, "evidence")
        check_moments(evidence)
        require(osa.document_hash(evidence) == evidence_hash, f"evidence {short}: the hash does not match")
        require(evidence_hash in named, f"evidence {short}: no proof names it")
        members = (evidence["document_hash"], evidence["role"], evidence["id"])
        require(all(members == proof for proof in named[evidence_hash]), f"evidence {short}: document_hash, role and id must be those of the record")


def check_folder(folder: pathlib.Path, methods: dict[str, Method] | None = None) -> int:
    """Check the records of one folder. `methods` gives the methods of layers that the caller can check, by name."""
    data = load_json(folder / "records.json")
    shape = isinstance(data, dict) and isinstance(data.get("records"), list) and isinstance(data.get("manifests"), dict)
    require(shape, "records.json must have a list `records` and an object `manifests`")
    require(isinstance(data.get("evidence", {}), dict), "`evidence` in records.json must be an object")
    agreement = Agreement(methods)
    for index, record in enumerate(data["records"], start=1):
        try:
            agreement.register(record)
        except Failure as failure:
            raise Failure(f"record {index}: {failure}") from None
        except BAD_INPUT as error:
            raise Failure(f"record {index}: {type(error).__name__}: {error}") from None
    check_manifests(folder, data)
    check_evidence(agreement, data)
    return len(data["records"])


def main() -> int:
    folders = [pathlib.Path(arg) for arg in sys.argv[1:]] or sorted(p.parent for p in (ROOT / "examples").glob("*/records.json"))
    failed = False
    for folder in folders:
        try:
            count = check_folder(folder)
            print(f"ok    {folder.name}: {count} records")
        except Failure as failure:
            failed = True
            print(f"FAIL  {folder.name}: {failure}")
        except (*BAD_INPUT, OSError) as error:
            failed = True
            print(f"FAIL  {folder.name}: {type(error).__name__}: {error}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
