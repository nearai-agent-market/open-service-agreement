#!/usr/bin/env python3
"""Tests of the verifier: record sets that must pass and record sets that must fail.

Each bad set is signed in full with the test keys, so that it fails for the rule that it breaks
and not for a signature.
"""
import base64
import contextlib
import copy
import functools
import hashlib
import io
import itertools
import json
import pathlib
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import build_example as build
import osa
import verify

AGREEMENT = "11111111-2222-4333-8444-555555555555"
BODY = "ef" * 32
SIGNED = "2027-01-11T07:50:03Z"
OPENED = "2027-01-11T08:06:01Z"
CHARGED = "2027-01-12T13:40:05Z"
# With the Terms of the example: delivery is due 2 days after OPENED, acceptance 3 days after CHARGED,
# and the dormancy period ends 7 days after term.starts_at or after the last charge.
DELIVERY_DEADLINE = "2027-01-13T08:06:01Z"
ACCEPTANCE_DEADLINE = "2027-01-15T13:40:05Z"
DORMANCY_DEADLINE = "2027-01-18T08:00:00Z"
# With `weekly`: the term starts on Monday 11 January at 10:00 in Kyiv, so the units are the Mondays at 08:00 UTC.
MONDAY_1 = "2027-01-11T08:00:00Z"
MONDAY_2 = "2027-01-18T08:00:00Z"



def encode_point(point: osa.Point) -> bytes:
    """The 32 bytes of a point (RFC 8032, section 5.1.2): y, and the lowest bit of x in the highest bit."""
    x, y = point
    return (y | (x & 1) << 255).to_bytes(32, "little")


def key_text(data: bytes) -> str:
    return osa.b58encode(data)


def order_of(point: osa.Point) -> int:
    return next(order for order in (1, 2, 4, 8) if osa.multiply_point(point, order) == osa.NEUTRAL_POINT)


@functools.cache
def small_order_points() -> dict[int, list[osa.Point]]:
    """The eight points of small order, by their order.

    No encoding is written here. A point of the curve times the order of the base point is a point
    of small order. The function takes points until one result has the order 8. The eight multiples
    of that result are all the points of small order.
    """
    for y in range(2, 200):
        point = osa.decode_point(y.to_bytes(32, "little"))
        if point is None:
            continue
        result = osa.multiply_point(point, osa.BASE_POINT_ORDER)
        if osa.multiply_point(result, 4) != osa.NEUTRAL_POINT:
            break
    else:
        raise AssertionError("no point gives a result of the order 8")
    points: dict[int, list[osa.Point]] = {}
    for times in range(8):
        multiple = osa.multiply_point(result, times)
        points.setdefault(order_of(multiple), []).append(multiple)
    return points


def base_point() -> osa.Point:
    """The base point of Ed25519 (RFC 8032, section 5.1): the point with y = 4/5 and an even x."""
    y = 4 * pow(5, -1, osa.FIELD_PRIME) % osa.FIELD_PRIME
    return osa.decode_point(y.to_bytes(32, "little"))


def secret_number(private_key: Ed25519PrivateKey) -> int:
    """The number that gives the public key from the base point (RFC 8032, section 5.1.5)."""
    seed = private_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return int.from_bytes(hashlib.sha512(seed).digest()[:32], "little") & (2**254 - 8) | 2**254


def hash_number(point_r: bytes, key: bytes, message: bytes) -> int:
    """The number k of a signature (RFC 8032, section 5.1.7): the SHA-512 hash of R, of the key and of the message."""
    return int.from_bytes(hashlib.sha512(point_r + key + message).digest(), "little") % osa.BASE_POINT_ORDER


def signature_by_hand(private_key: Ed25519PrivateKey, message: bytes, point_r: bytes, times: int, key: bytes | None = None) -> bytes:
    """A signature that the holder of a private key makes with a point R of its choice.

    `times` says how many times the base point is in that R. `key` is the public key that the
    signature is for, when it is not the key that the library gives. S is `times` plus k times the
    secret number, so a part of R or of the key that has small order is not in S.
    """
    key = key or osa.b58decode(osa.public_key_text(private_key))
    number_s = (times + hash_number(point_r, key, message) * secret_number(private_key)) % osa.BASE_POINT_ORDER
    return point_r + number_s.to_bytes(32, "little")


def equation_times_8_is_true(key: bytes, message: bytes, signature: bytes) -> bool:
    """The form of the equation of a signature that has the factor 8 on each side (RFC 8032, section 5.1.7). A library can check this form."""
    point_r, number_s = signature[:32], int.from_bytes(signature[32:], "little")
    right = osa.add_points(osa.decode_point(point_r), osa.multiply_point(osa.decode_point(key), hash_number(point_r, key, message)))
    return osa.multiply_point(base_point(), 8 * number_s) == osa.multiply_point(right, 8)


# How many times the base point is in the point R of a signature that a test makes by hand.
TIMES_IN_R = 7 * 2**200 + 5


def signature_for_one_form_of_the_equation(private_key: Ed25519PrivateKey, message: bytes) -> str:
    """A signature in base58 whose point R is a multiple of the base point plus a point of the order 8.

    The equation with the factor 8 is true for it, and the equation with no factor is not. Thus
    one library accepts it and a different library refuses it.
    """
    point_r = osa.add_points(osa.multiply_point(base_point(), TIMES_IN_R), small_order_points()[8][0])
    return osa.b58encode(signature_by_hand(private_key, message, encode_point(point_r), TIMES_IN_R))


LAYER_METHOD = "example.com/test"


def layer_message(purpose: str, hex_hash: str) -> bytes:
    """The bytes that a key signs in the method of a layer that only these tests have."""
    return b"method of the tests\n" + purpose.encode() + b"\n" + bytes.fromhex(hex_hash)


def layer_proof_is_valid(holder: dict, proof: dict, purpose: str, hex_hash: str, terms: dict) -> bool:
    """The check of that method. A proof has a `signature`. It can have a `note`, and the check does not read it."""
    return osa.signature_is_valid(holder["key"], proof["signature"], layer_message(purpose, hex_hash))


METHODS = {LAYER_METHOD: verify.Method(lambda holder: None, layer_proof_is_valid)}


def layer_method_of(*roles: str):
    """Terms where each of these roles has the method of the layer."""

    def change(terms: dict, ledger: build.Ledger) -> None:
        for role in roles:
            if role == "arbiter":
                with_dispute(terms, ledger)
            verify.role_holder(role, terms)["method"] = LAYER_METHOD

    return change


def registry_id_of(registry_id: str):
    """Terms where the registry has this `id`."""

    def change(terms: dict, ledger: build.Ledger) -> None:
        terms["registry"]["id"] = registry_id

    return change


def attester_method_of(role: str, method: str):
    """Terms where the attester of the role has this method."""

    def change(terms: dict, ledger: build.Ledger) -> None:
        verify.role_holder(role, terms)["attester"]["method"] = method

    return change


class Ledger(build.Ledger):
    """A ledger for the tests.

    The keys in `layer_roles` make their proofs by the method of the layer. An attester in
    `attesters` that is not a role gets a key of its own, and its `id` is its name and `.example`.
    """

    def __init__(
        self,
        agreement_id: str,
        layer_roles: tuple[str, ...] = (),
        attesters: dict[str, str] | None = None,
        nep413_roles: tuple[str, ...] = (),
    ) -> None:
        super().__init__(agreement_id, attesters=attesters, nep413_roles=nep413_roles)
        self.layer_roles = layer_roles
        for name in sorted(set(self.attesters.values()) - set(build.ROLES)):
            self.keys[name] = build.test_key(name)
            self.holder(name, f"{name}.example")

    def proof(self, role: str, purpose: str, hex_hash: str) -> dict:
        if role in self.layer_roles:
            return {"signature": osa.sign(self.keys[role], layer_message(purpose, hex_hash))}
        return super().proof(role, purpose, hex_hash)


def with_dispute(terms: dict, ledger: build.Ledger) -> None:
    terms["dispute"] = {
        "arbiter": ledger.holder("arbiter", "arbiter.example"),
        "response_period": {"unit": "day", "count": 2},
        "decision_period": {"unit": "day", "count": 3},
        "on_no_decision": "reject",
    }


def cap_of(amount: str):
    def change(terms: dict, ledger: build.Ledger) -> None:
        terms["limits"] = {"total_cap": amount}

    return change


def weekly(terms: dict, ledger: build.Ledger) -> None:
    terms["rates"][0]["schedule_rrule"] = "FREQ=WEEKLY;BYDAY=MO"
    terms["limits"] = {"total_cap": "30000000"}


def per_message(terms: dict, ledger: build.Ledger) -> None:
    """Pay per unit with a weekly statement, as flow 4."""
    rate = terms["rates"][0]
    rate["fixed_price"] = "400000"
    del rate["delivery_period"]
    rate["settle"] = {
        "mode": "statement",
        "statement_period": {"unit": "week", "count": 1},
        "acceptance_period": {"unit": "day", "count": 2},
        "on_silence": "accept",
    }
    terms["limits"] = {"period_caps": [{"period": {"unit": "week", "count": 1}, "amount": "30000000"}]}


class Scenario:
    """One agreement that a test builds record by record."""

    def __init__(
        self,
        folder: pathlib.Path,
        *changes,
        registered_at: str = SIGNED,
        layer_roles: tuple[str, ...] = (),
        attesters: dict[str, str] | None = None,
        nep413_roles: tuple[str, ...] = (),
        methods: dict | None = None,
    ) -> None:
        """The Terms of the example, with these changes.

        The roles in `layer_roles` have the method of the layer in the Terms, and the keys in it
        make their proofs by that method. `attesters` gives the roles that have the method
        `attested`, each with the name of the key of its attester. The roles and the attesters in
        `nep413_roles` have the method `nep413`. `methods` are the methods of layers that the verifier knows.
        `evidence` goes to the file when a test sets it.
        """
        self.folder = folder
        self.methods = methods
        self.ledger = Ledger(AGREEMENT, layer_roles, attesters, nep413_roles)
        self.ids = itertools.count(1)
        self.manifests: dict = {}
        self.evidence: dict | None = None
        document = build.audit_terms(self.ledger, "ab" * 32)
        for change in (layer_method_of(*(role for role in layer_roles if role in build.ROLES)), *changes):
            change(document, self.ledger)
        self.terms = self.ledger.register(document, registered_at)

    def new_id(self) -> str:
        return f"00000000-0000-4000-8000-{next(self.ids):012d}"

    def event_document(self, kind: str, by: str, at: str, **members) -> dict:
        document = {
            **self.ledger.header("event"),
            "event_id": self.new_id(),
            "terms_hash": self.terms["document_hash"],
            "kind": kind,
            "issued_by": by,
            "issued_at": at,
            **members,
            "extensions": {},
        }
        return document

    def event(self, kind: str, by: str, at: str, roles=None, **members) -> dict:
        return self.ledger.register(self.event_document(kind, by, at, **members), at, roles)

    def open(self, at: str = OPENED, **members) -> dict:
        return self.event("open", "provider", at, service="site_audit", **members)

    def charge(self, opened: dict, at: str = CHARGED, roles=None, **members) -> dict:
        document = {
            **self.ledger.header("charge"),
            "charge_id": self.new_id(),
            "terms_hash": opened["document"]["terms_hash"],
            "service": "site_audit",
            "quantity": 1,
            "amount": self.terms["document"]["rates"][0].get("fixed_price", "15000000"),
            "event_hash": opened["document_hash"],
            "delivery_hash": "cd" * 32,
            "issued_at": at,
            "extensions": {},
        }
        document.update(members)
        return self.ledger.register({name: value for name, value in document.items() if value is not None}, at, roles)

    def job(self) -> dict:
        """The `open` event and the Charge of the example. It returns the Charge."""
        return self.charge(self.open())

    def seal(self, record: dict) -> dict:
        """Register the last record again, after a test changed its proofs. The registration hash covers the proofs."""
        registration = record["registration"]
        record["registration"] = self.ledger.registration(
            record["document_hash"], record["signatures"], registration["registered_at"], registration.get("previous_hash")
        )
        return record

    def write(self, text: str | None = None) -> None:
        data = {"records": self.ledger.records, "manifests": self.manifests}
        if self.evidence is not None:
            data["evidence"] = self.evidence
        (self.folder / "records.json").write_text(text or json.dumps(data, ensure_ascii=False), encoding="utf-8")

    def check(self) -> int:
        self.write()
        return verify.check_folder(self.folder, self.methods)


class Case(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory(prefix="osa-test-")
        self.addCleanup(self.directory.cleanup)
        self.folder = pathlib.Path(self.directory.name)

    def scenario(self, *changes, **options) -> Scenario:
        return Scenario(self.folder, *changes, **options)

    def assertFails(self, scenario: Scenario, text: str) -> None:
        with self.assertRaises(verify.Failure) as caught:
            scenario.check()
        self.assertIn(text, str(caught.exception))

    def assertPasses(self, scenario: Scenario) -> None:
        self.assertEqual(scenario.check(), len(scenario.ledger.records))


class Examples(Case):
    def test_examples_pass(self) -> None:
        for folder in sorted(build.EXAMPLES.iterdir()):
            self.assertEqual(verify.check_folder(folder), 4, folder.name)

    def test_build_gives_the_same_bytes(self) -> None:
        for make in (build.single_job, build.silent_acceptance, build.attested_client, build.nep413_client):
            folder, output = make()
            text = json.dumps(output, ensure_ascii=False, indent=2) + "\n"
            self.assertEqual((folder / "records.json").read_text(encoding="utf-8"), text, folder.name)

    def test_the_third_example_has_the_evidence_of_each_proof_of_the_client(self) -> None:
        _, output = build.attested_client()
        proofs = [item["proof"] for record in output["records"] for item in record["signatures"] if item["role"] == "client"]
        self.assertEqual([record["document"].get("kind") or record["document"]["type"] for record in output["records"]], ["terms", "open", "charge", "accept"])
        self.assertEqual(sorted(proof["evidence_hash"] for proof in proofs), sorted(output["evidence"]))
        self.assertEqual(len(output["evidence"]), 2)

    def test_the_fourth_example_has_a_client_that_signs_with_a_wallet(self) -> None:
        _, output = build.nep413_client()
        parties = output["records"][0]["document"]["parties"]
        self.assertEqual({name: parties["client"][name] for name in ("id", "method")}, {"id": "alice.near", "method": "nep413"})
        self.assertEqual(parties["provider"]["method"], "ed25519")
        proofs = [item["proof"] for record in output["records"] for item in record["signatures"] if item["role"] == "client"]
        self.assertEqual([sorted(proof) for proof in proofs], [["signature"], ["signature"]])

    def test_the_documents_of_the_first_example_keep_their_hashes(self) -> None:
        _, output = build.single_job()
        self.assertEqual(
            [record["document_hash"] for record in output["records"]],
            [
                "b1732763c54bc7430e40359d26809054647782098926d5ab159663c7c3decf08",
                "3748e5cf90075a8bd38647df490c968b676e06673621ebdaad0917646c0045aa",
                "13a00420e83545aa23d374b1111f340e18b0bb0520abb26572ff5f45fb29e780",
                "eeb02027b1d72cb0f46aed312d6a3b4001d99504d9dbcd56c866b240dd6da878",
            ],
        )


class Text(Case):
    """Rules of the JSON profile that apply to the text of the file."""

    def raw(self, old: str, new: str) -> Scenario:
        scenario = self.scenario()
        scenario.job()
        text = json.dumps({"records": scenario.ledger.records, "manifests": {}}, ensure_ascii=False)
        self.assertEqual(text.count(old), 1, old)
        scenario.write(text.replace(old, new))
        return scenario

    def assertTextFails(self, scenario: Scenario, text: str) -> None:
        with self.assertRaises(verify.Failure) as caught:
            verify.check_folder(scenario.folder)
        self.assertIn(text, str(caught.exception))

    def test_a_member_written_two_times(self) -> None:
        scenario = self.raw('"amount": "15000000"', '"amount": "99000000", "amount": "15000000"')
        self.assertTextFails(scenario, "written two times")

    def test_a_fraction(self) -> None:
        self.assertTextFails(self.raw('"quantity": 1,', '"quantity": 1.0,'), "not written as an integer")

    def test_an_exponent(self) -> None:
        self.assertTextFails(self.raw('"quantity": 1,', '"quantity": 1e0,'), "not written as an integer")

    def test_null_in_extensions(self) -> None:
        scenario = self.raw('"issued_at": "2027-01-12T13:40:05Z", "extensions": {}', '"issued_at": "2027-01-12T13:40:05Z", "extensions": {"x": null}')
        self.assertTextFails(scenario, "extensions")

    def test_a_lone_surrogate(self) -> None:
        scenario = self.raw('"issued_at": "2027-01-12T13:40:05Z", "extensions": {}', '"issued_at": "2027-01-12T13:40:05Z", "extensions": {"x": "\\ud800"}')
        self.assertTextFails(scenario, "record 3")


class Tool(Case):
    """The tool reports a failure. It does not stop with a traceback."""

    def run_main(self, *folders: pathlib.Path) -> tuple[int, str]:
        output = io.StringIO()
        argv, sys.argv = sys.argv, ["verify.py", *map(str, folders)]
        try:
            with contextlib.redirect_stdout(output):
                code = verify.main()
        finally:
            sys.argv = argv
        return code, output.getvalue()

    def test_bad_input_is_a_failure_and_the_next_folder_is_checked(self) -> None:
        cut = self.folder / "cut"
        cut.mkdir()
        (cut / "records.json").write_text('{"records": [', encoding="utf-8")
        empty = self.folder / "empty"
        empty.mkdir()
        good = build.EXAMPLES / "single-job"
        code, output = self.run_main(cut, empty, good)
        self.assertEqual(code, 1)
        self.assertIn("FAIL  cut", output)
        self.assertIn("FAIL  empty", output)
        self.assertIn("ok    single-job", output)

    def test_a_missing_file_of_a_manifest(self) -> None:
        scenario = self.scenario()
        manifest = {"salt": "0" * 32, "text": "", "files": [{"name": "none.txt", "media_type": "text/plain", "size": 1, "hash": "00" * 32}]}
        scenario.manifests[osa.document_hash(manifest)] = manifest
        scenario.event("note", "client", OPENED, body_hash=osa.document_hash(manifest))
        scenario.write()
        code, output = self.run_main(scenario.folder)
        self.assertEqual(code, 1)
        self.assertIn("FAIL", output)

    def test_a_file_name_with_a_path(self) -> None:
        scenario = self.scenario()
        manifest = {"salt": "0" * 32, "text": "", "files": [{"name": "../records.json", "media_type": "text/plain", "size": 1, "hash": "00" * 32}]}
        scenario.manifests[osa.document_hash(manifest)] = manifest
        scenario.event("note", "client", OPENED, body_hash=osa.document_hash(manifest))
        self.assertFails(scenario, "files/0/name")

    def test_a_period_that_the_calendar_cannot_hold(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["rates"][0]["settle"]["acceptance_period"] = {"unit": "day", "count": 2**53 - 1}

        scenario = self.scenario(change)
        scenario.job()
        self.assertFails(scenario, "record 3: OverflowError")


class Records(Case):
    """Hash, proofs, registration and the chain of registrations (section 3)."""

    def test_the_registration_hash_is_the_hash_of_four_members(self) -> None:
        def signatures_hash(record: dict) -> str:
            entries = ['{"proof":{"signature":"%s"},"role":"%s"}' % (item["proof"]["signature"], item["role"]) for item in record["signatures"]]
            return hashlib.sha256(("[" + ",".join(entries) + "]").encode("utf-8")).hexdigest()

        scenario = self.scenario()
        note = scenario.event("note", "client", OPENED)
        self.assertEqual([item["role"] for item in scenario.terms["signatures"]], ["client", "provider"])
        first = '{"document_hash":"%s","registered_at":"%s","signatures_hash":"%s"}' % (scenario.terms["document_hash"], SIGNED, signatures_hash(scenario.terms))
        first_hash = hashlib.sha256(first.encode("utf-8")).hexdigest()
        second = '{"document_hash":"%s","previous_hash":"%s","registered_at":"%s","signatures_hash":"%s"}' % (
            note["document_hash"],
            first_hash,
            OPENED,
            signatures_hash(note),
        )
        self.assertEqual(scenario.terms["registration"]["hash"], first_hash)
        self.assertNotIn("previous_hash", scenario.terms["registration"])
        self.assertEqual(note["registration"]["previous_hash"], first_hash)
        self.assertEqual(note["registration"]["hash"], hashlib.sha256(second.encode("utf-8")).hexdigest())
        self.assertPasses(scenario)

    def test_a_second_record_that_names_no_record(self) -> None:
        scenario = self.scenario()
        document = scenario.event_document("note", "client", OPENED)
        scenario.ledger.records.append(scenario.ledger.record(document, OPENED, None))
        self.assertFails(scenario, "record 2: the registration has no previous_hash")

    def test_a_first_record_that_names_a_record(self) -> None:
        scenario = self.scenario()
        terms = scenario.terms
        terms["registration"] = scenario.ledger.registration(terms["document_hash"], terms["signatures"], SIGNED, "ab" * 32)
        self.assertFails(scenario, "record 1: the first record of an agreement has no previous_hash")

    def test_a_record_that_names_an_unknown_record(self) -> None:
        scenario = self.scenario()
        document = scenario.event_document("note", "client", OPENED)
        scenario.ledger.records.append(scenario.ledger.record(document, OPENED, "ab" * 32))
        self.assertFails(scenario, "record 2: previous_hash does not name the registration of the record before")

    def test_two_records_after_one_record(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED)
        document = scenario.event_document("note", "provider", OPENED)
        scenario.ledger.records.append(scenario.ledger.record(document, OPENED, scenario.terms["registration"]["hash"]))
        self.assertFails(scenario, "record 3: previous_hash names a record that a different record follows already")

    def test_records_in_a_changed_order(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED)
        scenario.event("note", "provider", OPENED)
        records = scenario.ledger.records
        records[1], records[2] = records[2], records[1]
        self.assertFails(scenario, "record 2: previous_hash does not name the registration of the record before")

    def test_a_record_taken_out_of_the_chain(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED)
        scenario.event("note", "provider", OPENED)
        del scenario.ledger.records[1]
        self.assertFails(scenario, "record 2: previous_hash does not name the registration of the record before")

    def test_a_registration_that_the_registry_makes_again(self) -> None:
        scenario = self.scenario()
        first = scenario.event("note", "client", OPENED)
        scenario.event("note", "provider", "2027-01-11T08:06:03Z")
        again = scenario.ledger.registration(first["document_hash"], first["signatures"], "2027-01-11T08:06:02Z", scenario.terms["registration"]["hash"])
        first["registration"] = again
        self.assertFails(scenario, "record 3: previous_hash does not name the registration of the record before")

    def test_a_time_that_goes_back(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED)
        scenario.event("note", "client", "2027-01-11T08:06:00Z")
        self.assertFails(scenario, "earlier than in the record before")

    def test_two_records_in_one_second(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED)
        scenario.event("note", "provider", OPENED)
        self.assertPasses(scenario)

    def test_a_changed_registration_time(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED)["registration"]["registered_at"] = "2027-01-11T08:06:02Z"
        self.assertFails(scenario, "the hash of the registration does not match the registration")

    def test_a_changed_registration_time_with_a_new_hash(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        registration = record["registration"]
        registration["registered_at"] = "2027-01-11T08:06:02Z"
        registration["hash"] = osa.registration_hash(record["document_hash"], record["signatures"], registration["registered_at"], registration["previous_hash"])
        self.assertFails(scenario, "the registration proof is not valid")

    def test_a_changed_proof_of_a_registered_record(self) -> None:
        scenario = self.scenario(layer_roles=("client",), methods=METHODS)
        record = scenario.event("note", "client", OPENED)
        self.assertPasses(scenario)
        record["signatures"][0]["proof"]["note"] = "the check of the method does not read this member"
        self.assertFails(scenario, "record 2: the hash of the registration does not match the registration")
        scenario.seal(record)
        self.assertPasses(scenario)

    def test_the_proofs_of_terms_in_a_changed_order(self) -> None:
        scenario = self.scenario()
        scenario.terms["signatures"].reverse()
        self.assertFails(scenario, "record 1: the hash of the registration does not match the registration")

    def test_a_registration_hash_with_no_hash_of_the_signatures(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        registration = record["registration"]
        members = {"document_hash": record["document_hash"], "previous_hash": registration["previous_hash"], "registered_at": OPENED}
        registration["hash"] = osa.document_hash(members)
        registration["proof"] = scenario.ledger.proof("registry", "registration", registration["hash"])
        self.assertFails(scenario, "record 2: the hash of the registration does not match the registration")

    def test_a_changed_hash_of_a_registration(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED)["registration"]["hash"] = "ab" * 32
        self.assertFails(scenario, "the hash of the registration does not match the registration")

    def test_a_registration_with_no_previous_hash_in_the_signature(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        signed = osa.registration_hash(record["document_hash"], record["signatures"], OPENED)
        record["registration"]["proof"]["signature"] = osa.sign_registration(scenario.ledger.keys["registry"], signed)
        self.assertFails(scenario, "the registration proof is not valid")

    def test_a_registration_signed_over_the_document_hash(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["registration"]["proof"]["signature"] = osa.sign_registration(scenario.ledger.keys["registry"], record["document_hash"])
        self.assertFails(scenario, "the registration proof is not valid")

    def test_the_signed_message_is_the_marker_and_the_hash(self) -> None:
        document = osa.signed_message(osa.DOCUMENT_MARKER, "ab" * 32)
        registration = osa.signed_message(osa.REGISTRATION_MARKER, "ab" * 32)
        self.assertEqual(document, b"osa:document:" + b"\xab" * 32)
        self.assertEqual(registration, b"osa:registration:" + b"\xab" * 32)
        self.assertEqual((len(document), len(registration)), (45, 49))

    def test_the_signatures_of_an_example_cover_the_marker_and_the_hash(self) -> None:
        _, output = build.single_job()
        charge = output["records"][2]
        terms = output["records"][0]["document"]

        def check(key: str, proof: dict, message: bytes) -> None:
            Ed25519PublicKey.from_public_bytes(osa.b58decode(key)).verify(osa.b58decode(proof["signature"]), message)

        provider = terms["parties"]["provider"]["key"]
        check(provider, charge["signatures"][0]["proof"], b"osa:document:" + bytes.fromhex(charge["document_hash"]))
        registration = charge["registration"]
        check(terms["registry"]["key"], registration["proof"], b"osa:registration:" + bytes.fromhex(registration["hash"]))

    def test_a_document_signature_with_no_marker(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["proof"]["signature"] = osa.sign(scenario.ledger.keys["client"], bytes.fromhex(record["document_hash"]))
        scenario.seal(record)
        self.assertFails(scenario, "the client proof is not valid")

    def test_a_registration_signature_with_no_marker(self) -> None:
        scenario = self.scenario()
        registration = scenario.event("note", "client", OPENED)["registration"]
        registration["proof"]["signature"] = osa.sign(scenario.ledger.keys["registry"], bytes.fromhex(registration["hash"]))
        self.assertFails(scenario, "the registration proof is not valid")

    def test_a_document_signature_with_the_registration_marker(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["proof"]["signature"] = osa.sign_registration(scenario.ledger.keys["client"], record["document_hash"])
        scenario.seal(record)
        self.assertFails(scenario, "the client proof is not valid")

    def test_a_registration_signature_with_the_document_marker(self) -> None:
        scenario = self.scenario()
        registration = scenario.event("note", "client", OPENED)["registration"]
        registration["proof"]["signature"] = osa.sign_document(scenario.ledger.keys["registry"], registration["hash"])
        self.assertFails(scenario, "the registration proof is not valid")

    def test_a_signature_of_another_role(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["proof"]["signature"] = osa.sign_document(scenario.ledger.keys["provider"], record["document_hash"])
        scenario.seal(record)
        self.assertFails(scenario, "the client proof is not valid")

    def test_a_changed_document(self) -> None:
        scenario = self.scenario()
        scenario.job()["document"]["amount"] = "1"
        self.assertFails(scenario, "document_hash does not match the document")

    def test_a_role_that_signs_two_times(self) -> None:
        scenario = self.scenario()
        signatures = scenario.terms["signatures"]
        signatures.insert(0, {"role": "client", "proof": scenario.terms["registration"]["proof"]})
        self.assertFails(scenario, "signatures")

    def test_terms_with_one_signature(self) -> None:
        scenario = self.scenario()
        del scenario.terms["signatures"][0]
        self.assertFails(scenario, "signatures")

    def test_a_charge_signed_by_the_client(self) -> None:
        scenario = self.scenario()
        scenario.charge(scenario.open(), roles=["client"])
        self.assertFails(scenario, "signatures")

    def test_a_key_that_is_not_32_bytes(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            with_dispute(terms, ledger)
            terms["dispute"]["arbiter"]["key"] = "z" * 44

        self.assertFails(self.scenario(change), "dispute.arbiter.key: an Ed25519 public key is 32 bytes long")

    def test_a_signature_that_is_not_64_bytes(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["proof"]["signature"] = "z" * 88
        scenario.seal(record)
        self.assertFails(scenario, "the client proof is not valid")

    def test_a_signature_that_ends_with_a_line_break(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["proof"]["signature"] += "\n"
        scenario.seal(record)
        self.assertFails(scenario, "the client proof: signature")

    def test_a_proof_of_the_method_ed25519_with_one_more_member(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["proof"]["note"] = "x"
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof: $: Additional properties are not allowed")

    def test_a_proof_of_the_method_ed25519_with_no_signature(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["proof"] = {"note": "x"}
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof: $: 'signature' is a required property")

    def test_the_same_id_with_another_hash(self) -> None:
        scenario = self.scenario(cap_of("60000000"))
        first = scenario.job()
        scenario.charge(scenario.ledger.records[1], charge_id=first["document"]["charge_id"], delivery_hash="aa" * 32)
        self.assertFails(scenario, "is registered already")

    def test_the_same_document_two_times(self) -> None:
        scenario = self.scenario(cap_of("60000000"))
        first = scenario.job()
        scenario.ledger.register(first["document"], CHARGED)
        self.assertFails(scenario, "registered two times")


class Keys(Case):
    """The key rule of the method `ed25519` (methods/ed25519.md): a public key is a point of the curve, and the point has the order of the base point."""

    def assertOnCurve(self, point: osa.Point) -> None:
        x, y = point
        self.assertEqual((y * y - x * x) % osa.FIELD_PRIME, (1 + osa.CURVE_D * x * x * y * y) % osa.FIELD_PRIME)

    def assertKeyFails(self, data: bytes, text: str) -> None:
        with self.assertRaises(ValueError) as caught:
            osa.check_public_key(key_text(data))
        self.assertIn(text, str(caught.exception))

    def test_the_base_point_times_its_order_is_the_neutral_element(self) -> None:
        base = base_point()
        self.assertOnCurve(base)
        self.assertEqual(base[0] % 2, 0)
        self.assertEqual(osa.multiply_point(base, osa.BASE_POINT_ORDER), osa.NEUTRAL_POINT)
        before = osa.multiply_point(base, osa.BASE_POINT_ORDER - 1)
        self.assertNotEqual(before, osa.NEUTRAL_POINT)
        self.assertEqual(osa.add_points(before, base), osa.NEUTRAL_POINT)
        self.assertEqual(osa.multiply_point(base, 0), osa.NEUTRAL_POINT)
        self.assertEqual(osa.decode_point(encode_point(base)), base)

    def test_the_arithmetic_gives_the_public_key_of_the_library(self) -> None:
        # RFC 8032, section 5.1.5: the public key is the base point times a number made from the private key.
        for name in ("one", "two", "three"):
            private_key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(f"key arithmetic/{name}".encode()).digest())
            public_key = key_text(encode_point(osa.multiply_point(base_point(), secret_number(private_key))))
            self.assertEqual(public_key, osa.public_key_text(private_key))
            osa.check_public_key(public_key)

    def test_each_key_of_the_examples_passes(self) -> None:
        for make in (build.single_job, build.silent_acceptance):
            _, output = make()
            terms = output["records"][0]["document"]
            holders = [terms["parties"]["client"], terms["parties"]["provider"], terms["registry"]]
            if "dispute" in terms:
                holders.append(terms["dispute"]["arbiter"])
            for holder in holders:
                osa.check_public_key(holder["key"])
        for role in build.ROLES:
            osa.check_public_key(build.Ledger(AGREEMENT).public_key(role))

    def test_a_key_of_each_small_order(self) -> None:
        points = small_order_points()
        self.assertEqual({order: len(found) for order, found in points.items()}, {1: 1, 2: 1, 4: 2, 8: 4})
        self.assertEqual(points[1], [osa.NEUTRAL_POINT])
        self.assertEqual(len({point for found in points.values() for point in found}), 8)
        for order, found in points.items():
            for point in found:
                with self.subTest(order=order, point=point):
                    self.assertOnCurve(point)
                    self.assertEqual(osa.decode_point(encode_point(point)), point)
                    self.assertKeyFails(encode_point(point), "the public key does not have the order of the base point")

    def test_a_key_with_a_part_of_small_order(self) -> None:
        """A key of an honest program plus a point of small order. Its order is 2, 4 or 8 times the order of the base point."""
        honest = osa.decode_point(osa.b58decode(build.Ledger(AGREEMENT).public_key("client")))
        for order, found in small_order_points().items():
            for point in found:
                if point == osa.NEUTRAL_POINT:
                    continue
                with self.subTest(order=order, point=point):
                    key = osa.add_points(honest, point)
                    self.assertOnCurve(key)
                    self.assertEqual(osa.multiply_point(key, osa.BASE_POINT_ORDER), osa.multiply_point(point, osa.BASE_POINT_ORDER))
                    self.assertNotEqual(osa.multiply_point(key, 8), osa.NEUTRAL_POINT)
                    self.assertKeyFails(encode_point(key), "the public key does not have the order of the base point")

    def test_a_key_with_y_not_smaller_than_the_prime(self) -> None:
        for y in (osa.FIELD_PRIME, osa.FIELD_PRIME + 1, 2**255 - 1):
            for sign in (0, 1):
                with self.subTest(y=y, sign=sign):
                    self.assertKeyFails((y | sign << 255).to_bytes(32, "little"), "does not decode to a point of the curve")

    def test_a_key_with_x_zero_and_the_sign_bit(self) -> None:
        for y in (1, osa.FIELD_PRIME - 1):
            self.assertEqual(osa.decode_point(y.to_bytes(32, "little")), (0, y))
            self.assertKeyFails((y | 1 << 255).to_bytes(32, "little"), "does not decode to a point of the curve")

    def test_a_key_that_is_not_a_point_of_the_curve(self) -> None:
        prime = osa.FIELD_PRIME
        y = next(y for y in range(2, 200) if osa.decode_point(y.to_bytes(32, "little")) is None)
        # Euler's criterion: the x^2 that the curve gives for this y is not a square, so no x exists.
        x_squared = (y * y - 1) * pow(osa.CURVE_D * y * y + 1, -1, prime) % prime
        self.assertEqual(pow(x_squared, (prime - 1) // 2, prime), prime - 1)
        self.assertKeyFails(y.to_bytes(32, "little"), "does not decode to a point of the curve")

    def test_terms_with_an_arbiter_key_of_small_order(self) -> None:
        for order, found in small_order_points().items():
            def change(terms: dict, ledger: build.Ledger, key: str = key_text(encode_point(found[0]))) -> None:
                with_dispute(terms, ledger)
                terms["dispute"]["arbiter"]["key"] = key

            with self.subTest(order=order):
                self.assertFails(self.scenario(change), "record 1: dispute.arbiter.key: the public key does not have the order of the base point")

    def test_terms_with_a_weak_key_of_each_role(self) -> None:
        key = key_text(encode_point(small_order_points()[8][0]))
        names = {"client": "parties.client", "provider": "parties.provider", "arbiter": "dispute.arbiter", "registry": "registry"}
        for role, name in names.items():
            def change(terms: dict, ledger: build.Ledger, role: str = role) -> None:
                if role == "arbiter":
                    with_dispute(terms, ledger)
                verify.role_holder(role, terms)["key"] = key

            with self.subTest(role=role):
                self.assertFails(self.scenario(change), f"record 1: {name}.key: the public key does not have the order of the base point")

    def test_terms_with_a_key_that_has_a_part_of_small_order(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            honest = osa.decode_point(osa.b58decode(terms["parties"]["client"]["key"]))
            terms["parties"]["client"]["key"] = key_text(encode_point(osa.add_points(honest, small_order_points()[8][0])))

        self.assertFails(self.scenario(change), "record 1: parties.client.key: the public key does not have the order of the base point")


class Signatures(Case):
    """The check of a signature of the method `ed25519` (methods/ed25519.md).

    RFC 8032 permits two forms of the equation of a signature, and libraries do not agree about
    some encodings. Each signature that the check refuses here is one that a library accepts.
    """

    MESSAGE = osa.signed_message(osa.DOCUMENT_MARKER, "ab" * 32)

    def setUp(self) -> None:
        super().setUp()
        self.key = build.test_key("client")
        self.public = osa.b58decode(osa.public_key_text(self.key))

    def is_valid(self, signature: bytes, key: bytes | None = None) -> bool:
        return osa.signature_is_valid(key_text(key or self.public), osa.b58encode(signature), self.MESSAGE)

    def assertOnlyTheEquationIsTrue(self, signature: bytes, key: bytes | None = None) -> None:
        """The equation with the factor 8 is true for the signature, and the check refuses it."""
        self.assertTrue(equation_times_8_is_true(key or self.public, self.MESSAGE, signature))
        self.assertFalse(self.is_valid(signature, key))

    def test_a_signature_of_the_library(self) -> None:
        signature = self.key.sign(self.MESSAGE)
        self.assertTrue(equation_times_8_is_true(self.public, self.MESSAGE, signature))
        self.assertTrue(self.is_valid(signature))

    def test_a_signature_by_hand_with_a_multiple_of_the_base_point(self) -> None:
        point_r = encode_point(osa.multiply_point(base_point(), TIMES_IN_R))
        signature = signature_by_hand(self.key, self.MESSAGE, point_r, TIMES_IN_R)
        self.assertTrue(equation_times_8_is_true(self.public, self.MESSAGE, signature))
        self.assertTrue(self.is_valid(signature))

    def test_a_point_r_with_a_part_of_small_order(self) -> None:
        multiple = osa.multiply_point(base_point(), TIMES_IN_R)
        for order, found in small_order_points().items():
            for point in found:
                if point == osa.NEUTRAL_POINT:
                    continue
                with self.subTest(order=order, point=point):
                    point_r = encode_point(osa.add_points(multiple, point))
                    self.assertOnlyTheEquationIsTrue(signature_by_hand(self.key, self.MESSAGE, point_r, TIMES_IN_R))

    def test_a_point_r_of_small_order(self) -> None:
        for order, found in small_order_points().items():
            for point in found:
                with self.subTest(order=order, point=point):
                    self.assertOnlyTheEquationIsTrue(signature_by_hand(self.key, self.MESSAGE, encode_point(point), 0))

    def test_a_point_r_in_a_second_encoding(self) -> None:
        """The neutral element has x = 0 and y = 1. RFC 8032 refuses the same point with y plus the prime, and with the bit of x set."""
        for number in (osa.FIELD_PRIME + 1, 1 | 1 << 255):
            with self.subTest(number=number):
                point_r = number.to_bytes(32, "little")
                self.assertIsNone(osa.decode_point(point_r))
                self.assertFalse(self.is_valid(signature_by_hand(self.key, self.MESSAGE, point_r, 0)))

    def test_a_number_s_that_is_not_less_than_the_order(self) -> None:
        signature = self.key.sign(self.MESSAGE)
        number_s = int.from_bytes(signature[32:], "little") + osa.BASE_POINT_ORDER
        self.assertOnlyTheEquationIsTrue(signature[:32] + number_s.to_bytes(32, "little"))

    def test_a_key_with_a_part_of_small_order(self) -> None:
        point_r = encode_point(osa.multiply_point(base_point(), TIMES_IN_R))
        for order, found in small_order_points().items():
            for point in found:
                if point == osa.NEUTRAL_POINT:
                    continue
                with self.subTest(order=order, point=point):
                    key = encode_point(osa.add_points(osa.decode_point(self.public), point))
                    self.assertOnlyTheEquationIsTrue(signature_by_hand(self.key, self.MESSAGE, point_r, TIMES_IN_R, key), key)

    def test_a_record_with_such_a_proof_of_a_party(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        message = osa.signed_message(osa.DOCUMENT_MARKER, record["document_hash"])
        record["signatures"][0]["proof"]["signature"] = signature_for_one_form_of_the_equation(scenario.ledger.keys["client"], message)
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof is not valid")

    def test_a_record_with_such_a_proof_of_the_registry(self) -> None:
        scenario = self.scenario()
        registration = scenario.event("note", "client", OPENED)["registration"]
        message = osa.signed_message(osa.REGISTRATION_MARKER, registration["hash"])
        registration["proof"]["signature"] = signature_for_one_form_of_the_equation(scenario.ledger.keys["registry"], message)
        self.assertFails(scenario, "record 2: the registration proof is not valid")


class Methods(Case):
    """Methods of a layer (section 3.2.1). The verifier gets the method of the layer from these tests."""

    def layer_proof(self, scenario: Scenario, role: str, purpose: str, hex_hash: str) -> dict:
        return {"signature": osa.sign(scenario.ledger.keys[role], layer_message(purpose, hex_hash))}

    def test_a_party_with_a_method_of_a_layer(self) -> None:
        scenario = self.scenario(layer_roles=("client",), methods=METHODS)
        self.assertEqual(scenario.terms["document"]["parties"]["client"]["method"], LAYER_METHOD)
        self.assertEqual(scenario.terms["document"]["parties"]["provider"]["method"], "ed25519")
        charge = scenario.job()
        scenario.event("accept", "client", "2027-01-13T07:15:02Z", charge_hash=charge["document_hash"])
        self.assertPasses(scenario)

    def test_each_role_with_a_method_of_a_layer(self) -> None:
        scenario = self.scenario(layer_roles=("client", "provider", "arbiter", "registry"), methods=METHODS)
        charge = scenario.job()
        contest = scenario.event("contest", "client", "2027-01-13T09:20:14Z", charge_hash=charge["document_hash"], body_hash=BODY)
        scenario.event("decide", "arbiter", "2027-01-15T11:30:47Z", event_hash=contest["document_hash"], amount="9000000", body_hash=BODY)
        self.assertPasses(scenario)

    def test_a_record_of_the_registry_with_a_method_of_a_layer(self) -> None:
        scenario = self.scenario(layer_roles=("registry",), methods=METHODS)
        charge = scenario.job()
        scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        self.assertPasses(scenario)

    def test_terms_with_a_method_that_the_verifier_does_not_know(self) -> None:
        names = {"client": "parties.client", "provider": "parties.provider", "arbiter": "dispute.arbiter", "registry": "registry"}
        for role, name in names.items():
            with self.subTest(role=role):
                scenario = self.scenario(layer_roles=(role,))
                self.assertFails(scenario, f"record 1: {name}.method: the script cannot check the method {LAYER_METHOD}")

    def test_a_proof_of_the_method_ed25519_for_a_role_with_a_method_of_a_layer(self) -> None:
        scenario = self.scenario(layer_method_of("client"), methods=METHODS)
        self.assertFails(scenario, "record 1: the client proof is not valid")

    def test_a_proof_of_a_method_of_a_layer_for_a_role_with_the_method_ed25519(self) -> None:
        scenario = self.scenario(methods=METHODS)
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["proof"] = self.layer_proof(scenario, "client", "document", record["document_hash"])
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof is not valid")

    def test_a_document_proof_of_a_layer_made_for_a_registration(self) -> None:
        scenario = self.scenario(layer_roles=("client",), methods=METHODS)
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["proof"] = self.layer_proof(scenario, "client", "registration", record["document_hash"])
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof is not valid")

    def test_a_registration_proof_of_the_method_ed25519_for_a_registry_with_a_method_of_a_layer(self) -> None:
        scenario = self.scenario(layer_roles=("registry",), methods=METHODS)
        registration = scenario.event("note", "client", OPENED)["registration"]
        registration["proof"] = {"signature": osa.sign_registration(scenario.ledger.keys["registry"], registration["hash"])}
        self.assertFails(scenario, "record 2: the registration proof is not valid")

    def test_a_registration_proof_of_a_method_of_a_layer_for_a_registry_with_the_method_ed25519(self) -> None:
        scenario = self.scenario(methods=METHODS)
        registration = scenario.event("note", "client", OPENED)["registration"]
        registration["proof"] = self.layer_proof(scenario, "registry", "registration", registration["hash"])
        self.assertFails(scenario, "record 2: the registration proof is not valid")

    def test_a_registration_proof_of_a_layer_made_for_a_document(self) -> None:
        scenario = self.scenario(layer_roles=("registry",), methods=METHODS)
        registration = scenario.event("note", "client", OPENED)["registration"]
        registration["proof"] = self.layer_proof(scenario, "registry", "document", registration["hash"])
        self.assertFails(scenario, "record 2: the registration proof is not valid")


class Attested(Case):
    """The method `attested` (methods/attested.md): a role with no key, and an attester that makes its proofs."""

    def accepted_job(self, scenario: Scenario) -> dict:
        charge = scenario.job()
        return scenario.event("accept", "client", "2027-01-13T07:15:02Z", charge_hash=charge["document_hash"])

    def note(self, **options) -> tuple[Scenario, dict, dict]:
        """A scenario where the client has an attester, a `note` event of the client, and the proof of that event."""
        scenario = self.scenario(attesters={"client": "registry"}, **options)
        record = scenario.event("note", "client", OPENED)
        return scenario, record, record["signatures"][0]["proof"]

    def attestation_hash(self, record: dict, role: str = "client") -> str:
        return osa.attestation_hash(record["document_hash"], record["signatures"][0]["proof"]["evidence_hash"], role)

    def test_a_client_with_the_registry_as_its_attester(self) -> None:
        scenario = self.scenario(attesters={"client": "registry"})
        terms = scenario.terms["document"]
        self.assertEqual(terms["parties"]["client"], {"id": "registry.example/users/alice", "method": "attested", "attester": terms["registry"]})
        self.assertEqual(terms["parties"]["provider"]["method"], "ed25519")
        self.assertEqual(sorted(scenario.terms["signatures"][0]["proof"]), ["attester_proof", "evidence_hash"])
        self.accepted_job(scenario)
        self.assertPasses(scenario)

    def test_an_attester_that_is_not_the_registry(self) -> None:
        scenario = self.scenario(attesters={"client": "sso"})
        terms = scenario.terms["document"]
        attester = {"id": "sso.example", "method": "ed25519", "key": scenario.ledger.public_key("sso")}
        self.assertEqual(terms["parties"]["client"]["attester"], attester)
        self.assertNotEqual(attester["key"], terms["registry"]["key"])
        self.accepted_job(scenario)
        self.assertPasses(scenario)

    def test_a_different_attester_for_each_party(self) -> None:
        scenario = self.scenario(attesters={"client": "sso", "provider": "bank"})
        parties = scenario.terms["document"]["parties"]
        self.assertNotEqual(parties["client"]["attester"], parties["provider"]["attester"])
        self.accepted_job(scenario)
        self.assertPasses(scenario)

    def test_one_attester_for_the_two_parties(self) -> None:
        scenario = self.scenario(attesters={"client": "registry", "provider": "registry"})
        self.accepted_job(scenario)
        self.assertPasses(scenario)

    def test_an_arbiter_with_an_attester(self) -> None:
        scenario = self.scenario(with_dispute, attesters={"arbiter": "registry"})
        self.assertEqual(scenario.terms["document"]["dispute"]["arbiter"]["method"], "attested")
        charge = scenario.job()
        contest = scenario.event("contest", "client", "2027-01-13T09:20:14Z", charge_hash=charge["document_hash"], body_hash=BODY)
        scenario.event("decide", "arbiter", "2027-01-15T11:30:47Z", event_hash=contest["document_hash"], amount="9000000", body_hash=BODY)
        self.assertPasses(scenario)

    def test_an_attester_with_a_method_of_a_layer(self) -> None:
        scenario = self.scenario(attester_method_of("client", LAYER_METHOD), attesters={"client": "sso"}, layer_roles=("sso",), methods=METHODS)
        self.accepted_job(scenario)
        self.assertPasses(scenario)

    def test_an_attester_with_a_method_that_the_verifier_does_not_know(self) -> None:
        scenario = self.scenario(attester_method_of("client", LAYER_METHOD), attesters={"client": "sso"}, layer_roles=("sso",))
        self.assertFails(scenario, f"record 1: parties.client.attester.method: the script cannot check the method {LAYER_METHOD}")

    def test_a_proof_of_the_method_ed25519_for_a_role_with_an_attester(self) -> None:
        scenario, record, _ = self.note()
        record["signatures"][0]["proof"] = {"signature": osa.sign_document(scenario.ledger.keys["client"], record["document_hash"])}
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof: $: 'evidence_hash' is a required property")

    def test_an_attester_proof_made_for_a_document(self) -> None:
        scenario, record, proof = self.note()
        proof["attester_proof"] = scenario.ledger.proof("registry", "document", self.attestation_hash(record))
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof is not valid")

    def test_an_attester_proof_made_for_a_registration(self) -> None:
        scenario, record, proof = self.note()
        proof["attester_proof"] = scenario.ledger.proof("registry", "registration", self.attestation_hash(record))
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof is not valid")

    def test_an_attester_proof_for_the_document_hash(self) -> None:
        scenario, record, proof = self.note()
        proof["attester_proof"] = scenario.ledger.proof("registry", "attestation", record["document_hash"])
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof is not valid")

    def test_an_attester_proof_of_a_key_that_is_not_the_key_of_the_attester(self) -> None:
        scenario, record, proof = self.note()
        proof["attester_proof"] = scenario.ledger.proof("client", "attestation", self.attestation_hash(record))
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof is not valid")

    def test_an_attestation_for_a_different_role(self) -> None:
        scenario, record, proof = self.note()
        proof["attester_proof"] = scenario.ledger.proof("registry", "attestation", self.attestation_hash(record, "provider"))
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof is not valid")

    def test_the_proofs_of_two_parties_with_one_attester_in_the_wrong_entries(self) -> None:
        scenario = self.scenario(attesters={"client": "registry", "provider": "registry"})
        client, provider = scenario.terms["signatures"]
        client["proof"], provider["proof"] = provider["proof"], client["proof"]
        scenario.seal(scenario.terms)
        self.assertFails(scenario, "record 1: the client proof is not valid")

    def test_the_proof_of_a_different_document(self) -> None:
        scenario, first, proof = self.note()
        second = scenario.event("note", "client", "2027-01-11T08:07:00Z")
        second["signatures"][0]["proof"] = copy.deepcopy(proof)
        scenario.seal(second)
        self.assertFails(scenario, "record 3: the client proof is not valid")

    def test_a_changed_evidence_hash(self) -> None:
        scenario, record, proof = self.note()
        self.assertPasses(scenario)
        proof["evidence_hash"] = "ab" * 32
        self.assertFails(scenario, "record 2: the hash of the registration does not match the registration")
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof is not valid")

    def test_a_proof_with_one_more_member(self) -> None:
        scenario, record, proof = self.note()
        proof["note"] = "x"
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof: $: Additional properties are not allowed")

    def test_an_attester_proof_with_one_more_member(self) -> None:
        scenario, record, proof = self.note()
        proof["attester_proof"]["note"] = "x"
        scenario.seal(record)
        self.assertFails(scenario, "record 2: the client proof: attester_proof: $: Additional properties are not allowed")

    def test_the_registry_with_the_method_attested(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["registry"] = {"id": "registry.example", "method": "attested", "attester": ledger.holder("arbiter", "arbiter.example")}

        self.assertFails(self.scenario(change), "record 1: registry/method")

    def test_an_attester_with_an_attester(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            client = terms["parties"]["client"]
            client["attester"] = {"id": "sso.example", "method": "attested", "attester": client["attester"]}

        self.assertFails(self.scenario(change, attesters={"client": "registry"}), "record 1: parties/client/attester/method")

    def test_an_attester_with_a_weak_key(self) -> None:
        key = key_text(encode_point(small_order_points()[8][0]))

        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["parties"]["client"]["attester"]["key"] = key

        scenario = self.scenario(change, attesters={"client": "sso"})
        self.assertFails(scenario, "record 1: parties.client.attester.key: the public key does not have the order of the base point")

    def test_a_role_with_an_attester_and_a_key(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["parties"]["client"]["key"] = ledger.public_key("client")

        self.assertFails(self.scenario(change, attesters={"client": "registry"}), "record 1: parties/client: 'key' is not one of")

    def test_a_role_with_the_method_attested_and_no_attester(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            del terms["parties"]["client"]["attester"]

        self.assertFails(self.scenario(change, attesters={"client": "registry"}), "record 1: parties/client: 'attester' is a required property")

    # The evidence

    def test_the_evidence_of_each_proof(self) -> None:
        scenario = self.scenario(attesters={"client": "sso", "provider": "bank"})
        self.accepted_job(scenario)
        scenario.evidence = scenario.ledger.evidence
        self.assertEqual(len(scenario.evidence), 5)
        self.assertPasses(scenario)

    def test_records_with_no_evidence_in_the_file(self) -> None:
        scenario, _, _ = self.note()
        scenario.evidence = {}
        self.assertPasses(scenario)

    def test_evidence_that_is_not_an_object(self) -> None:
        scenario, _, _ = self.note()
        scenario.evidence = []
        self.assertFails(scenario, "`evidence` in records.json must be an object")

    def test_evidence_with_a_hash_that_does_not_match(self) -> None:
        scenario, _, proof = self.note()
        scenario.evidence = copy.deepcopy(scenario.ledger.evidence)
        scenario.evidence[proof["evidence_hash"]]["authenticated_by"] = ["passkey"]
        self.assertFails(scenario, f"evidence {proof['evidence_hash'][:8]}: the hash does not match")

    def test_evidence_that_no_proof_names(self) -> None:
        scenario, _, proof = self.note()
        evidence = copy.deepcopy(scenario.ledger.evidence[proof["evidence_hash"]])
        evidence["salt"] = "0" * 32
        scenario.evidence = {osa.document_hash(evidence): evidence}
        self.assertFails(scenario, "no proof names it")

    def test_one_evidence_for_the_proofs_of_two_documents(self) -> None:
        scenario, record, proof = self.note()
        of_the_terms = scenario.terms["signatures"][0]["proof"]["evidence_hash"]
        proof["evidence_hash"] = of_the_terms
        proof["attester_proof"] = scenario.ledger.proof("registry", "attestation", self.attestation_hash(record))
        scenario.seal(record)
        scenario.evidence = {of_the_terms: scenario.ledger.evidence[of_the_terms]}
        self.assertFails(scenario, f"evidence {of_the_terms[:8]}: document_hash, role and id must be those of the record")

    def test_evidence_that_does_not_name_its_record(self) -> None:
        for name, value in (("document_hash", "ab" * 32), ("role", "provider"), ("id", "registry.example/users/bob")):
            with self.subTest(member=name):
                scenario, record, proof = self.note()
                evidence = {**scenario.ledger.evidence[proof["evidence_hash"]], name: value}
                proof["evidence_hash"] = osa.document_hash(evidence)
                proof["attester_proof"] = scenario.ledger.proof("registry", "attestation", self.attestation_hash(record))
                scenario.seal(record)
                scenario.evidence = {proof["evidence_hash"]: evidence}
                self.assertFails(scenario, f"evidence {proof['evidence_hash'][:8]}: document_hash, role and id must be those of the record")

    def test_evidence_with_a_moment_that_is_not_in_the_calendar(self) -> None:
        scenario, _, proof = self.note()
        scenario.evidence = copy.deepcopy(scenario.ledger.evidence)
        scenario.evidence[proof["evidence_hash"]]["approved_at"] = "2027-02-30T08:00:00Z"
        self.assertFails(scenario, "approved_at: '2027-02-30T08:00:00Z' is not a moment of the calendar")


class Nep413(Case):
    """The method `nep413` (methods/nep413.md): a role or an attester that signs with a key of a NEAR account."""

    # The tests of the library near-api-js (test/unit/signers/key_pair_signer.test.ts) have these values:
    # the nonce and the signatures in base64, and the private key of this public key.
    NEAR_KEY = "2RM3EotCzEiVobm6aMjaup43k8cFffR4KHFtrqbZ79Qy"
    NEAR_NONCE = base64.b64decode("KNV0cOpvJ50D5vfF9pqWom8wo2sliQ4W+Wa7uZ3Uk6Y=")
    NEAR_SIGNATURES = {
        None: "NnJgPU1Ql7ccRTITIoOVsIfElmvH1RV7QAT4a9Vh6ShCOnjIzRwxqX54JzoQ/nK02p7VBMI2vJn48rpImIJwAw==",
        "http://localhost:3000": "zzZQ/GwAjrZVrTIFlvmmQbDQHllfzrr8urVWHaRt5cPfcXaCSZo35c5LDpPpTKivR6BxLyb3lcPM0FfCW5lcBQ==",
    }
    CALLBACK = "https://registry.example/signed"
    # The recipient of each message, with the registry of the Terms of the tests.
    RECIPIENT = "osa:registry.example"

    def accepted_job(self, scenario: Scenario) -> dict:
        charge = scenario.job()
        return scenario.event("accept", "client", "2027-01-13T07:15:02Z", charge_hash=charge["document_hash"])

    def decided_job(self, scenario: Scenario) -> dict:
        """A job that the client contests and the arbiter decides."""
        charge = scenario.job()
        contest = scenario.event("contest", "client", "2027-01-13T09:20:14Z", charge_hash=charge["document_hash"], body_hash=BODY)
        return scenario.event("decide", "arbiter", "2027-01-15T11:30:47Z", event_hash=contest["document_hash"], amount="9000000", body_hash=BODY)

    def note(self, **options) -> tuple[Scenario, dict]:
        """A scenario where the client signs with a wallet, and a `note` event of the client."""
        scenario = self.scenario(nep413_roles=("client",), **options)
        return scenario, scenario.event("note", "client", OPENED)

    def with_proof(self, scenario: Scenario, record: dict, proof: dict) -> Scenario:
        record["signatures"][0]["proof"] = proof
        scenario.seal(record)
        return scenario

    def signed_by_the_client(self, scenario: Scenario, signed: bytes) -> dict:
        return {"signature": osa.sign(scenario.ledger.keys["client"], signed)}

    # The signed bytes

    def test_the_signed_bytes_are_those_that_a_library_of_near_signs(self) -> None:
        signed = osa.nep413_signed_bytes("Hello NEAR!", self.NEAR_NONCE, "round-toad.testnet")
        self.assertEqual(signed.hex(), "0198ecdf67dae6002236d212f4446cfc8ca66639f204caeacd5ef6f5c68d17fa")
        for callback_url, in_base64 in self.NEAR_SIGNATURES.items():
            with self.subTest(callback_url=callback_url):
                signature = osa.b58encode(base64.b64decode(in_base64))
                signed = osa.nep413_signed_bytes("Hello NEAR!", self.NEAR_NONCE, "example.near", callback_url)
                self.assertTrue(osa.signature_is_valid(self.NEAR_KEY, signature, signed))
                other = next(url for url in self.NEAR_SIGNATURES if url != callback_url)
                self.assertFalse(osa.signature_is_valid(self.NEAR_KEY, signature, osa.nep413_signed_bytes("Hello NEAR!", self.NEAR_NONCE, "example.near", other)))

    def test_the_signed_bytes_of_each_purpose(self) -> None:
        hex_hash = "7a" * 32
        counts = {"document": "4d000000", "registration": "51000000", "attestation": "50000000"}
        for purpose, count in counts.items():
            with self.subTest(purpose=purpose):
                message = f"osa:{purpose}:{hex_hash}".encode()
                start = bytes.fromhex("9d010080") + bytes.fromhex(count) + message + bytes.fromhex(hex_hash) + bytes.fromhex("14000000") + b"osa:registry.example"
                self.assertEqual(osa.nep413_proof_bytes(purpose, hex_hash, "registry.example"), hashlib.sha256(start + b"\x00").digest())
                with_callback = start + b"\x01" + bytes.fromhex("1f000000") + self.CALLBACK.encode()
                self.assertEqual(osa.nep413_proof_bytes(purpose, hex_hash, "registry.example", self.CALLBACK), hashlib.sha256(with_callback).digest())

    def test_a_string_of_the_payload_has_the_count_of_its_bytes(self) -> None:
        self.assertEqual(osa.borsh_string("реєстр"), bytes.fromhex("0c000000") + "реєстр".encode())

    # Records that the check accepts

    def test_a_client_that_signs_with_a_wallet(self) -> None:
        scenario = self.scenario(nep413_roles=("client",))
        parties = scenario.terms["document"]["parties"]
        self.assertEqual(parties["client"], {"id": "registry.example/users/alice", "method": "nep413", "key": scenario.ledger.public_key("client")})
        self.assertEqual(parties["provider"]["method"], "ed25519")
        self.accepted_job(scenario)
        self.assertPasses(scenario)

    def test_the_two_parties_sign_with_wallets(self) -> None:
        scenario = self.scenario(nep413_roles=("client", "provider"))
        self.accepted_job(scenario)
        self.assertPasses(scenario)

    def test_a_proof_for_the_bytes_that_a_test_makes(self) -> None:
        """The message, the nonce and the recipient that the tests of refused records change one by one."""
        scenario, record = self.note()
        doc_hash = record["document_hash"]
        signed = osa.nep413_signed_bytes("osa:document:" + doc_hash, bytes.fromhex(doc_hash), self.RECIPIENT)
        self.assertPasses(self.with_proof(scenario, record, self.signed_by_the_client(scenario, signed)))

    def test_the_recipient_has_the_id_of_the_registry_of_the_terms(self) -> None:
        scenario = self.scenario(registry_id_of("other-registry.example"), nep413_roles=("client",))
        self.assertEqual(scenario.terms["document"]["registry"]["id"], "other-registry.example")
        self.accepted_job(scenario)
        self.assertPasses(scenario)

    def test_the_longest_id_of_the_registry(self) -> None:
        scenario = self.scenario(registry_id_of("r" * 128), nep413_roles=("client",))
        self.accepted_job(scenario)
        self.assertPasses(scenario)

    def test_an_id_of_the_registry_that_is_not_ascii_when_no_one_has_the_method(self) -> None:
        scenario = self.scenario(registry_id_of("реєстр.example"))
        scenario.job()
        self.assertPasses(scenario)

    def test_a_proof_with_a_callback_url(self) -> None:
        scenario, record = self.note()
        proof = scenario.ledger.nep413_proof("client", "document", record["document_hash"], self.CALLBACK)
        self.assertEqual(sorted(proof), ["callback_url", "signature"])
        self.assertPasses(self.with_proof(scenario, record, proof))

    def test_the_longest_callback_url(self) -> None:
        scenario, record = self.note()
        callback_url = self.CALLBACK + "/" + "a" * (2047 - len(self.CALLBACK))
        self.assertEqual(len(callback_url), 2048)
        self.assertPasses(self.with_proof(scenario, record, scenario.ledger.nep413_proof("client", "document", record["document_hash"], callback_url)))

    def test_an_arbiter_with_the_method_nep413(self) -> None:
        scenario = self.scenario(with_dispute, nep413_roles=("arbiter",))
        self.assertEqual(scenario.terms["document"]["dispute"]["arbiter"]["method"], "nep413")
        self.decided_job(scenario)
        self.assertPasses(scenario)

    def test_a_registry_with_the_method_nep413(self) -> None:
        scenario = self.scenario(nep413_roles=("registry",))
        self.assertEqual(scenario.terms["document"]["registry"]["method"], "nep413")
        charge = scenario.job()
        scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        self.assertPasses(scenario)

    def test_an_attester_with_the_method_nep413(self) -> None:
        scenario = self.scenario(attesters={"client": "sso"}, nep413_roles=("sso",))
        self.assertEqual(scenario.terms["document"]["parties"]["client"]["attester"]["method"], "nep413")
        self.accepted_job(scenario)
        self.assertPasses(scenario)

    def test_one_key_that_signs_for_each_purpose(self) -> None:
        """The registry is the attester of the client, so its key signs registrations, attestations and a record of its own."""
        scenario = self.scenario(attesters={"client": "registry"}, nep413_roles=("registry",))
        charge = scenario.job()
        scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        self.assertPasses(scenario)

    def test_each_role_with_the_method_nep413(self) -> None:
        scenario = self.scenario(with_dispute, nep413_roles=build.ROLES)
        self.decided_job(scenario)
        self.assertPasses(scenario)

    def test_a_second_version_of_the_terms(self) -> None:
        scenario = self.scenario(nep413_roles=("client",))
        document = copy.deepcopy(scenario.terms["document"])
        document.update({"version": 2, "previous_hash": scenario.terms["document_hash"], "offer_expires_at": "2027-01-12T08:00:00Z"})
        document.update({"effective_at": "2027-01-14T08:00:00Z", "limits": {"total_cap": "30000000"}})
        scenario.ledger.register(document, "2027-01-12T08:00:00Z")
        self.assertPasses(scenario)

    # Records that the check refuses

    def test_a_proof_of_the_method_ed25519_for_a_role_with_the_method_nep413(self) -> None:
        scenario, record = self.note()
        proof = {"signature": osa.sign_document(scenario.ledger.keys["client"], record["document_hash"])}
        self.assertFails(self.with_proof(scenario, record, proof), "record 2: the client proof is not valid")

    def test_a_proof_of_the_method_nep413_for_a_role_with_the_method_ed25519(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        proof = scenario.ledger.nep413_proof("client", "document", record["document_hash"])
        self.assertFails(self.with_proof(scenario, record, proof), "record 2: the client proof is not valid")

    def test_a_signature_for_a_different_recipient(self) -> None:
        """The first recipient is the `id` of the registry with no `osa:` before it: the name that a different service can have."""
        for recipient in ("registry.example", "osa:other.example", "OSA:registry.example", "osa:registry.example ", "osa:osa:registry.example"):
            with self.subTest(recipient=recipient):
                scenario, record = self.note()
                doc_hash = record["document_hash"]
                signed = osa.nep413_signed_bytes("osa:document:" + doc_hash, bytes.fromhex(doc_hash), recipient)
                self.assertFails(self.with_proof(scenario, record, self.signed_by_the_client(scenario, signed)), "record 2: the client proof is not valid")

    def test_a_signature_for_a_registry_that_the_terms_do_not_name(self) -> None:
        scenario = self.scenario(registry_id_of("other-registry.example"), nep413_roles=("client",))
        record = scenario.event("note", "client", OPENED)
        proof = self.signed_by_the_client(scenario, osa.nep413_proof_bytes("document", record["document_hash"], "registry.example"))
        self.assertFails(self.with_proof(scenario, record, proof), "record 2: the client proof is not valid")

    def test_an_id_of_the_registry_that_a_wallet_does_not_show_in_one_way(self) -> None:
        ids = {
            "not ASCII": "реєстр.example",
            "a space": "registry example",
            "a line break": "registry.example\nosa:other.example",
            "a control character": "registry.example\u0000",
            "129 characters": "r" * 129,
        }
        for name, registry_id in ids.items():
            with self.subTest(id=name):
                scenario = self.scenario(registry_id_of(registry_id), nep413_roles=("client",))
                self.assertFails(scenario, "record 1: registry.id: the id is not 1 to 128 visible ASCII characters, and parties.client has the method nep413")

    def test_such_an_id_of_the_registry_with_each_holder_of_the_method(self) -> None:
        holders = {
            "parties.provider": {"nep413_roles": ("provider",)},
            "dispute.arbiter": {"nep413_roles": ("arbiter",)},
            "registry": {"nep413_roles": ("registry",)},
            "parties.client.attester": {"attesters": {"client": "sso"}, "nep413_roles": ("sso",)},
        }
        for name, options in holders.items():
            with self.subTest(holder=name):
                scenario = self.scenario(with_dispute, registry_id_of("реєстр.example"), **options)
                self.assertFails(scenario, f"record 1: registry.id: the id is not 1 to 128 visible ASCII characters, and {name} has the method nep413")

    def test_a_signature_with_a_different_nonce(self) -> None:
        scenario, record = self.note()
        signed = osa.nep413_signed_bytes("osa:document:" + record["document_hash"], bytes(32), self.RECIPIENT)
        self.assertFails(self.with_proof(scenario, record, self.signed_by_the_client(scenario, signed)), "record 2: the client proof is not valid")

    def test_a_signature_with_a_different_message(self) -> None:
        for start in ("", "osa:registration:", "osa:attestation:", "OSA:DOCUMENT:", "osa:document: "):
            with self.subTest(start=start):
                scenario, record = self.note()
                doc_hash = record["document_hash"]
                signed = osa.nep413_signed_bytes(start + doc_hash, bytes.fromhex(doc_hash), self.RECIPIENT)
                self.assertFails(self.with_proof(scenario, record, self.signed_by_the_client(scenario, signed)), "record 2: the client proof is not valid")

    def test_a_signature_of_the_payload_and_not_of_its_hash(self) -> None:
        scenario, record = self.note()
        doc_hash = record["document_hash"]
        payload = osa.borsh_string("osa:document:" + doc_hash) + bytes.fromhex(doc_hash) + osa.borsh_string(self.RECIPIENT) + b"\x00"
        proof = self.signed_by_the_client(scenario, osa.NEP413_TAG.to_bytes(4, "little") + payload)
        self.assertFails(self.with_proof(scenario, record, proof), "record 2: the client proof is not valid")

    def test_a_signature_of_another_key(self) -> None:
        scenario, record = self.note()
        proof = scenario.ledger.nep413_proof("provider", "document", record["document_hash"])
        self.assertFails(self.with_proof(scenario, record, proof), "record 2: the client proof is not valid")

    def test_a_signature_for_one_form_of_the_equation(self) -> None:
        """The check of the signature is that of the method `ed25519`, so a library alone is not sufficient here also."""
        scenario, record = self.note()
        signed = osa.nep413_proof_bytes("document", record["document_hash"], "registry.example")
        self.assertPasses(self.with_proof(scenario, record, self.signed_by_the_client(scenario, signed)))
        proof = {"signature": signature_for_one_form_of_the_equation(scenario.ledger.keys["client"], signed)}
        self.assertFails(self.with_proof(scenario, record, proof), "record 2: the client proof is not valid")

    def test_the_proof_of_a_different_document(self) -> None:
        scenario, first = self.note()
        second = scenario.event("note", "client", "2027-01-11T08:07:00Z")
        self.with_proof(scenario, second, copy.deepcopy(first["signatures"][0]["proof"]))
        self.assertFails(scenario, "record 3: the client proof is not valid")

    def test_a_callback_url_that_is_not_the_one_that_the_wallet_signed(self) -> None:
        changes = {
            "one more": (None, self.CALLBACK),
            "none": (self.CALLBACK, None),
            "different": (self.CALLBACK, self.CALLBACK + "/"),
        }
        for name, (signed_url, url_in_the_proof) in changes.items():
            with self.subTest(change=name):
                scenario, record = self.note()
                proof = scenario.ledger.nep413_proof("client", "document", record["document_hash"], signed_url)
                proof.pop("callback_url", None)
                if url_in_the_proof is not None:
                    proof["callback_url"] = url_in_the_proof
                self.assertFails(self.with_proof(scenario, record, proof), "record 2: the client proof is not valid")

    def test_a_callback_url_with_no_character(self) -> None:
        scenario, record = self.note()
        proof = {**scenario.ledger.nep413_proof("client", "document", record["document_hash"]), "callback_url": ""}
        self.assertFails(self.with_proof(scenario, record, proof), "record 2: the client proof: callback_url:")

    def test_a_callback_url_that_a_wallet_does_not_sign_in_one_way(self) -> None:
        """The key signed each of these URLs, so the proof fails only for the characters or the length of the URL."""
        urls = {
            "not ASCII": "https://реєстр.example/signed",
            "a space": self.CALLBACK + " here",
            "a line break": self.CALLBACK + "\n",
            "2049 characters": self.CALLBACK + "/" + "a" * (2048 - len(self.CALLBACK)),
        }
        for name, callback_url in urls.items():
            with self.subTest(url=name):
                scenario, record = self.note()
                proof = scenario.ledger.nep413_proof("client", "document", record["document_hash"], callback_url)
                self.assertFails(self.with_proof(scenario, record, proof), "record 2: the client proof: callback_url:")

    def test_a_proof_with_one_more_member(self) -> None:
        scenario, record = self.note()
        proof = {**scenario.ledger.nep413_proof("client", "document", record["document_hash"]), "nonce": record["document_hash"]}
        self.assertFails(self.with_proof(scenario, record, proof), "record 2: the client proof: $: Additional properties are not allowed")

    def test_a_proof_with_no_signature(self) -> None:
        scenario, record = self.note()
        self.assertFails(self.with_proof(scenario, record, {"callback_url": self.CALLBACK}), "record 2: the client proof: $: 'signature' is a required property")

    def test_a_registration_proof_made_for_a_document(self) -> None:
        scenario = self.scenario(nep413_roles=("registry",))
        registration = scenario.event("note", "client", OPENED)["registration"]
        registration["proof"] = scenario.ledger.nep413_proof("registry", "document", registration["hash"])
        self.assertFails(scenario, "record 2: the registration proof is not valid")

    def test_a_proof_of_a_record_of_the_registry_made_for_a_registration(self) -> None:
        scenario = self.scenario(nep413_roles=("registry",))
        charge = scenario.job()
        record = scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        proof = scenario.ledger.nep413_proof("registry", "registration", record["document_hash"])
        self.assertFails(self.with_proof(scenario, record, proof), "record 4: the registry proof is not valid")

    def test_an_attester_proof_made_for_a_different_purpose(self) -> None:
        for purpose in ("document", "registration"):
            with self.subTest(purpose=purpose):
                scenario = self.scenario(attesters={"client": "sso"}, nep413_roles=("sso",))
                record = scenario.event("note", "client", OPENED)
                proof = record["signatures"][0]["proof"]
                attestation_hash = osa.attestation_hash(record["document_hash"], proof["evidence_hash"], "client")
                proof["attester_proof"] = scenario.ledger.nep413_proof("sso", purpose, attestation_hash)
                scenario.seal(record)
                self.assertFails(scenario, "record 2: the client proof is not valid")

    def test_a_registration_proof_of_the_method_ed25519_for_a_registry_with_the_method_nep413(self) -> None:
        scenario = self.scenario(nep413_roles=("registry",))
        registration = scenario.event("note", "client", OPENED)["registration"]
        registration["proof"] = {"signature": osa.sign_registration(scenario.ledger.keys["registry"], registration["hash"])}
        self.assertFails(scenario, "record 2: the registration proof is not valid")

    def test_a_registration_proof_of_the_method_nep413_for_a_registry_with_the_method_ed25519(self) -> None:
        scenario = self.scenario()
        registration = scenario.event("note", "client", OPENED)["registration"]
        registration["proof"] = scenario.ledger.nep413_proof("registry", "registration", registration["hash"])
        self.assertFails(scenario, "record 2: the registration proof is not valid")

    def test_a_weak_key(self) -> None:
        key = key_text(encode_point(small_order_points()[8][0]))

        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["parties"]["client"]["key"] = key

        self.assertFails(self.scenario(change, nep413_roles=("client",)), "record 1: parties.client.key: the public key does not have the order of the base point")

    def test_a_role_with_no_key(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            del terms["parties"]["client"]["key"]

        self.assertFails(self.scenario(change, nep413_roles=("client",)), "record 1: parties/client: 'key' is a required property")

    def test_a_role_with_one_more_member(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["parties"]["client"]["account"] = "alice.near"

        self.assertFails(self.scenario(change, nep413_roles=("client",)), "record 1: parties/client: 'account' is not one of")

    def test_a_changed_method_of_the_same_key(self) -> None:
        scenario = self.scenario()
        parties = copy.deepcopy(scenario.terms["document"]["parties"])
        parties["client"]["method"] = "nep413"
        document = copy.deepcopy(scenario.terms["document"])
        document.update({"version": 2, "previous_hash": scenario.terms["document_hash"], "offer_expires_at": "2027-01-12T08:00:00Z"})
        document.update({"effective_at": "2027-01-14T08:00:00Z", "parties": parties})
        scenario.ledger.register(document, "2027-01-12T08:00:00Z")
        self.assertFails(scenario, "parties must be the same in every version")


class Terms(Case):
    def change_terms(self, scenario: Scenario, at: str, **members) -> dict:
        document = copy.deepcopy(scenario.terms["document"])
        document.update({"version": 2, "previous_hash": scenario.terms["document_hash"], "offer_expires_at": at, "effective_at": "2027-01-14T08:00:00Z"})
        document.update(members)
        return scenario.ledger.register(document, at)

    def test_a_second_version(self) -> None:
        scenario = self.scenario()
        self.change_terms(scenario, "2027-01-12T08:00:00Z", limits={"total_cap": "30000000"})
        self.assertPasses(scenario)

    def test_version_1_two_times(self) -> None:
        scenario = self.scenario()
        document = copy.deepcopy(scenario.terms["document"])
        document["brief_hash"] = "aa" * 32
        scenario.ledger.register(document, SIGNED)
        self.assertFails(scenario, "the version is not one more")

    def test_another_agreement(self) -> None:
        scenario = self.scenario()
        self.change_terms(scenario, "2027-01-12T08:00:00Z", agreement_id="99999999-2222-4333-8444-555555555555")
        self.assertFails(scenario, "another agreement")

    def test_a_wrong_previous_hash(self) -> None:
        scenario = self.scenario()
        self.change_terms(scenario, "2027-01-12T08:00:00Z", previous_hash="ab" * 32)
        self.assertFails(scenario, "previous_hash is not the hash of the version in force")

    def test_a_changed_asset(self) -> None:
        scenario = self.scenario()
        self.change_terms(scenario, "2027-01-12T08:00:00Z", asset={"id": "EURC", "decimals": 6})
        self.assertFails(scenario, "asset must be the same in every version")

    def test_a_changed_method(self) -> None:
        scenario = self.scenario(methods=METHODS)
        parties = copy.deepcopy(scenario.terms["document"]["parties"])
        parties["client"]["method"] = LAYER_METHOD
        self.change_terms(scenario, "2027-01-12T08:00:00Z", parties=parties)
        self.assertFails(scenario, "parties must be the same in every version")

    def test_a_second_version_of_a_client_with_an_attester(self) -> None:
        scenario = self.scenario(attesters={"client": "registry"})
        self.change_terms(scenario, "2027-01-12T08:00:00Z", limits={"total_cap": "30000000"})
        self.assertPasses(scenario)

    def test_a_changed_attester(self) -> None:
        scenario = self.scenario(attesters={"client": "registry"})
        parties = copy.deepcopy(scenario.terms["document"]["parties"])
        parties["client"]["attester"] = scenario.ledger.holder("arbiter", "arbiter.example")
        self.change_terms(scenario, "2027-01-12T08:00:00Z", parties=parties)
        self.assertFails(scenario, "parties must be the same in every version")

    def test_a_changed_key(self) -> None:
        scenario = self.scenario()
        registry = copy.deepcopy(scenario.terms["document"]["registry"])
        registry["key"] = scenario.ledger.public_key("arbiter")
        self.change_terms(scenario, "2027-01-12T08:00:00Z", registry=registry)
        self.assertFails(scenario, "registry must be the same in every version")

    def test_registered_after_the_offer_expired(self) -> None:
        self.assertFails(self.scenario(registered_at="2027-01-12T08:00:01Z"), "registered after offer_expires_at")

    def test_registered_after_it_takes_effect(self) -> None:
        self.assertFails(self.scenario(registered_at="2027-01-11T08:00:01Z"), "registered after effective_at")

    def test_version_1_takes_effect_at_the_start(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["effective_at"] = "2027-01-11T09:00:00Z"

        self.assertFails(self.scenario(change), "effective_at must equal term.starts_at")

    def test_an_unknown_time_zone(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["term"]["timezone"] = "Europe/Nowhere"

        self.assertFails(self.scenario(change), "term.timezone")

    def test_a_date_that_is_not_in_the_calendar(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED)["document"]["issued_at"] = "2027-02-30T08:00:00Z"
        self.assertFails(scenario, "not a moment of the calendar")

    def test_a_charge_stays_under_the_version_of_its_open(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            del terms["rates"][0]["delivery_period"]

        scenario = self.scenario(change)
        opened = scenario.open()
        second = self.change_terms(scenario, "2027-01-12T08:00:00Z", limits={"total_cap": "30000000"})
        scenario.charge(opened, "2027-01-14T09:00:00Z", terms_hash=second["document_hash"])
        self.assertFails(scenario, "terms_hash is not the one of the open event")
        scenario.ledger.records.pop()
        scenario.charge(opened, "2027-01-14T09:00:00Z")
        self.assertPasses(scenario)

    def test_a_decision_has_the_proof_of_the_arbiter_of_its_terms_version(self) -> None:
        """Version 2 names a different arbiter. The charge is under version 1, so the arbiter of version 1 decides, also after version 2 is in effect."""
        scenario = self.scenario(with_dispute)
        charge = scenario.job()
        first_key, second_key = scenario.ledger.keys["arbiter"], build.test_key("second-arbiter")
        second_arbiter = {"id": "second-arbiter.example", "method": "ed25519", "key": osa.public_key_text(second_key)}
        second = self.change_terms(scenario, "2027-01-12T15:00:00Z", dispute={**scenario.terms["document"]["dispute"], "arbiter": second_arbiter})
        self.assertLess(second["document"]["effective_at"], "2027-01-15T11:30:47Z")
        contest = scenario.event("contest", "client", "2027-01-13T09:20:14Z", charge_hash=charge["document_hash"], body_hash=BODY)
        decision = {"event_hash": contest["document_hash"], "amount": "9000000", "body_hash": BODY}
        scenario.ledger.keys["arbiter"] = second_key
        scenario.event("decide", "arbiter", "2027-01-15T11:30:47Z", **decision)
        self.assertFails(scenario, "record 6: the arbiter proof is not valid")
        scenario.ledger.records.pop()
        scenario.ledger.keys["arbiter"] = first_key
        scenario.event("decide", "arbiter", "2027-01-15T11:30:47Z", **decision)
        self.assertPasses(scenario)


class Charges(Case):
    def test_an_amount_with_a_line_break(self) -> None:
        scenario = self.scenario()
        scenario.charge(scenario.open(), amount="15000000\n")
        self.assertFails(scenario, "amount")

    def test_an_id_with_a_line_break(self) -> None:
        scenario = self.scenario()
        scenario.charge(scenario.open(), charge_id="00000000-0000-4000-8000-000000000009\n")
        self.assertFails(scenario, "charge_id")

    def test_a_moment_out_of_range(self) -> None:
        scenario = self.scenario()
        scenario.charge(scenario.open(), issued_at="2027-13-45T25:61:61Z")
        self.assertFails(scenario, "issued_at")

    def test_a_charge_with_no_open(self) -> None:
        scenario = self.scenario()
        scenario.charge(scenario.open(), event_hash=None)
        self.assertFails(scenario, "'event_hash' is a required property")

    def test_a_charge_with_scheduled_at(self) -> None:
        scenario = self.scenario(weekly)
        scenario.charge(scenario.open(scheduled_at=MONDAY_1), scheduled_at=MONDAY_1)
        self.assertFails(scenario, "'scheduled_at' was unexpected")

    def test_a_charge_that_names_a_note(self) -> None:
        scenario = self.scenario()
        scenario.charge(scenario.event("note", "provider", OPENED))
        self.assertFails(scenario, "event_hash does not name a registered open event")

    def test_a_charge_for_another_service(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["rates"].append({**copy.deepcopy(terms["rates"][0]), "service": "page_fix"})

        scenario = self.scenario(change)
        scenario.charge(scenario.open(), service="page_fix")
        self.assertFails(scenario, "the open event is for another service")

    def test_a_charge_that_names_a_cancelled_open(self) -> None:
        scenario = self.scenario()
        opened = scenario.open()
        scenario.event("cancel", "provider", "2027-01-11T09:00:00Z", event_hash=opened["document_hash"])
        scenario.charge(opened)
        self.assertFails(scenario, "the open event is cancelled")

    def test_an_unknown_service(self) -> None:
        scenario = self.scenario()
        scenario.event("open", "provider", OPENED, service="nope")
        self.assertFails(scenario, "the Terms have no service 'nope'")

    def test_a_wrong_amount(self) -> None:
        scenario = self.scenario()
        scenario.charge(scenario.open(), amount="14000000")
        self.assertFails(scenario, "the amount is not quantity x fixed_price")

    def test_a_quantity_with_no_charge_cap(self) -> None:
        scenario = self.scenario(cap_of("30000000"))
        scenario.charge(scenario.open(), quantity=2, amount="30000000")
        self.assertFails(scenario, "quantity must be 1")

    def test_a_quantity_under_a_charge_cap(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["limits"] = {"total_cap": "30000000", "charge_cap": "30000000"}

        scenario = self.scenario(change)
        scenario.charge(scenario.open(), quantity=2, amount="30000000")
        self.assertPasses(scenario)
        scenario.ledger.records.pop()
        scenario.charge(scenario.ledger.records[1], quantity=3, amount="45000000")
        self.assertFails(scenario, "the amount is above the charge_cap of the agreement")

    def test_the_cap_of_a_service(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["rates"][0]["limits"] = {"total_cap": "10000000"}

        scenario = self.scenario(change)
        scenario.job()
        self.assertFails(scenario, "the total_cap of the service")

    def test_the_cap_of_the_agreement(self) -> None:
        scenario = self.scenario()
        scenario.job()
        scenario.charge(scenario.open("2027-01-12T14:00:00Z"), "2027-01-12T15:00:00Z")
        self.assertFails(scenario, "the total_cap of the agreement")

    def test_one_open_has_one_charge_in_mode_acceptance(self) -> None:
        scenario = self.scenario(cap_of("60000000"))
        opened = scenario.open()
        first = scenario.charge(opened)
        scenario.charge(opened, "2027-01-12T14:00:00Z")
        self.assertFails(scenario, "the unit has a charge already, and that charge is pending")
        scenario.ledger.records.pop()
        scenario.event("accept", "client", "2027-01-12T14:00:00Z", charge_hash=first["document_hash"])
        scenario.charge(opened, "2027-01-12T15:00:00Z")
        self.assertFails(scenario, "the unit has a charge already, and that charge is accepted")

    def test_a_cancelled_charge_counts_as_zero_and_frees_its_open(self) -> None:
        scenario = self.scenario()
        opened = scenario.open()
        first = scenario.charge(opened)
        scenario.event("cancel", "provider", "2027-01-12T14:00:00Z", charge_hash=first["document_hash"])
        scenario.charge(opened, "2027-01-12T15:00:00Z")
        self.assertPasses(scenario)

    def test_a_period_cap(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["rates"][0]["fixed_price"] = "400000"
            del terms["rates"][0]["delivery_period"]
            terms["limits"] = {"period_caps": [{"period": {"unit": "week", "count": 1}, "amount": "800000"}]}

        scenario = self.scenario(change)
        first = scenario.charge(scenario.open("2027-01-11T08:30:00Z"), "2027-01-11T09:00:00Z")
        second = scenario.charge(scenario.open("2027-01-11T09:30:00Z"), "2027-01-11T10:00:00Z")
        scenario.event("silence", "registry", "2027-01-14T09:00:00Z", charge_hash=first["document_hash"])
        scenario.event("silence", "registry", "2027-01-14T10:00:00Z", charge_hash=second["document_hash"])
        third = scenario.open("2027-01-18T07:00:00Z")
        scenario.charge(third, "2027-01-18T07:59:59Z")
        self.assertFails(scenario, "a period cap of the agreement")
        scenario.ledger.records.pop()
        scenario.charge(third, "2027-01-18T08:00:00Z")
        self.assertPasses(scenario)

    def test_the_end_of_the_term(self) -> None:
        scenario = self.scenario(cap_of("60000000"))
        first = scenario.job()
        scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=first["document_hash"])
        second = scenario.charge(scenario.open("2027-01-18T08:30:00Z"), "2027-01-18T09:00:00Z")
        scenario.event("silence", "registry", "2027-01-21T09:00:00Z", charge_hash=second["document_hash"])
        opened = scenario.open("2027-01-25T07:00:00Z")
        scenario.charge(opened, "2027-01-25T08:00:00Z")
        self.assertFails(scenario, "the agreement has ended")
        scenario.ledger.records.pop()
        third = scenario.charge(opened, "2027-01-25T07:59:59Z")
        scenario.event("accept", "client", "2027-01-26T10:00:00Z", charge_hash=third["document_hash"])
        self.assertPasses(scenario)
        scenario.open("2027-01-26T11:00:00Z")
        self.assertFails(scenario, "the agreement has ended")


class Schedule(Case):
    """An `open` event of a service with a schedule names its scheduled unit."""

    def test_a_weekly_job(self) -> None:
        scenario = self.scenario(weekly)
        first = scenario.charge(scenario.open(scheduled_at=MONDAY_1))
        scenario.event("accept", "client", "2027-01-13T07:15:02Z", charge_hash=first["document_hash"])
        second = scenario.charge(scenario.open("2027-01-18T08:10:00Z", scheduled_at=MONDAY_2), "2027-01-19T10:00:00Z")
        scenario.event("silence", "registry", "2027-01-22T10:00:00Z", charge_hash=second["document_hash"])
        self.assertPasses(scenario)

    def test_an_open_with_no_scheduled_at(self) -> None:
        scenario = self.scenario(weekly)
        scenario.open()
        self.assertFails(scenario, "the service has a schedule, so the open event must have scheduled_at")

    def test_scheduled_at_for_a_service_with_no_schedule(self) -> None:
        scenario = self.scenario()
        scenario.open(scheduled_at=MONDAY_1)
        self.assertFails(scenario, "the service has no schedule, so the open event must not have scheduled_at")

    def test_an_open_before_its_scheduled_moment(self) -> None:
        scenario = self.scenario(weekly)
        scenario.open("2027-01-18T07:59:59Z", scheduled_at=MONDAY_2)
        self.assertFails(scenario, "registered before the scheduled moment")

    def test_a_scheduled_moment_outside_the_term(self) -> None:
        scenario = self.scenario(weekly)
        scenario.open(scheduled_at="2027-01-04T08:00:00Z")
        self.assertFails(scenario, "scheduled_at is not in the term of the agreement")

    def test_two_opens_for_one_scheduled_unit(self) -> None:
        scenario = self.scenario(weekly)
        first = scenario.open(scheduled_at=MONDAY_1)
        scenario.open("2027-01-11T09:00:00Z", scheduled_at=MONDAY_1)
        self.assertFails(scenario, "the scheduled unit has an open event already")
        scenario.ledger.records.pop()
        scenario.event("cancel", "provider", "2027-01-11T08:30:00Z", event_hash=first["document_hash"])
        scenario.open("2027-01-11T09:00:00Z", scheduled_at=MONDAY_1)
        self.assertPasses(scenario)

    def test_one_scheduled_unit_has_one_charge(self) -> None:
        scenario = self.scenario(weekly)
        first = scenario.open(scheduled_at=MONDAY_1)
        scenario.charge(first, "2027-01-11T08:20:00Z")
        scenario.event("cancel", "provider", "2027-01-11T08:30:00Z", event_hash=first["document_hash"])
        scenario.charge(scenario.open("2027-01-11T09:00:00Z", scheduled_at=MONDAY_1), "2027-01-11T09:30:00Z")
        self.assertFails(scenario, "the unit has a charge already, and that charge is pending")

    def test_the_delivery_deadline_counts_from_the_scheduled_moment(self) -> None:
        scenario = self.scenario(weekly)
        opened = scenario.open(scheduled_at=MONDAY_1)
        scenario.event("late", "registry", "2027-01-13T07:59:59Z", event_hash=opened["document_hash"])
        self.assertFails(scenario, "registered before the delivery deadline")
        scenario.ledger.records.pop()
        scenario.event("late", "registry", "2027-01-13T08:00:00Z", event_hash=opened["document_hash"])
        self.assertPasses(scenario)

    def test_a_late_scheduled_unit_with_no_open(self) -> None:
        scenario = self.scenario(weekly)
        scenario.event("late", "registry", "2027-01-13T07:59:59Z", service="site_audit", scheduled_at=MONDAY_1)
        self.assertFails(scenario, "registered before the delivery deadline")
        scenario.ledger.records.pop()
        scenario.event("late", "registry", "2027-01-13T08:00:00Z", service="site_audit", scheduled_at=MONDAY_1)
        self.assertPasses(scenario)
        scenario.event("late", "registry", "2027-01-13T08:00:01Z", service="site_audit", scheduled_at=MONDAY_1)
        self.assertFails(scenario, "the unit is late already")
        scenario.ledger.records.pop()
        opened = scenario.open("2027-01-13T09:00:00Z", scheduled_at=MONDAY_1)
        scenario.charge(opened, "2027-01-13T10:00:00Z")
        scenario.event("end", "client", "2027-01-13T11:00:00Z")
        scenario.event("note", "provider", "2027-01-13T12:00:00Z")
        self.assertPasses(scenario)
        scenario.open("2027-01-13T12:30:00Z", scheduled_at=MONDAY_1)
        self.assertFails(scenario, "the agreement has ended")

    def test_an_open_after_the_delivery_deadline_needs_the_late_record(self) -> None:
        scenario = self.scenario(weekly)
        scenario.open("2027-01-13T09:00:00Z", scheduled_at=MONDAY_1)
        self.assertFails(scenario, "a late record of the registry is due since 2027-01-13T08:00:00Z")

    def test_a_late_record_names_the_open_when_the_unit_has_one(self) -> None:
        scenario = self.scenario(weekly)
        scenario.open(scheduled_at=MONDAY_1)
        scenario.event("late", "registry", "2027-01-13T08:00:00Z", service="site_audit", scheduled_at=MONDAY_1)
        self.assertFails(scenario, "the late record must name it with event_hash")

    def test_a_late_record_for_a_service_with_no_schedule(self) -> None:
        scenario = self.scenario()
        scenario.event("late", "registry", "2027-01-13T08:00:00Z", service="site_audit", scheduled_at=MONDAY_1)
        self.assertFails(scenario, "the service has no schedule")


class Statements(Case):
    """In mode `statement`, one `open` event applies to one statement period."""

    def test_many_charges_name_one_open(self) -> None:
        scenario = self.scenario(per_message)
        opened = scenario.open()
        for hour in range(9, 14):
            scenario.charge(opened, f"2027-01-12T{hour:02d}:00:00Z")
        self.assertPasses(scenario)

    def test_a_second_open_in_one_statement_period(self) -> None:
        scenario = self.scenario(per_message)
        first = scenario.open()
        scenario.open("2027-01-18T07:59:59Z")
        self.assertFails(scenario, "the service has an open event in this statement period already")
        scenario.ledger.records.pop()
        scenario.event("cancel", "provider", "2027-01-12T09:00:00Z", event_hash=first["document_hash"])
        scenario.open("2027-01-18T07:59:59Z")
        self.assertPasses(scenario)

    def test_a_charge_outside_the_statement_period_of_its_open(self) -> None:
        scenario = self.scenario(per_message)
        first = scenario.open()
        scenario.charge(first, "2027-01-18T07:59:59Z")
        scenario.charge(first, "2027-01-18T08:00:00Z")
        self.assertFails(scenario, "registered outside the statement period of the open event")
        scenario.ledger.records.pop()
        scenario.charge(scenario.open("2027-01-18T08:00:00Z"), "2027-01-18T08:00:00Z")
        self.assertPasses(scenario)

    def test_the_period_cap_of_the_week(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            per_message(terms, ledger)
            terms["limits"]["period_caps"][0]["amount"] = "800000"

        scenario = self.scenario(change)
        opened = scenario.open()
        scenario.charge(opened, "2027-01-12T09:00:00Z")
        scenario.charge(opened, "2027-01-12T10:00:00Z")
        scenario.charge(opened, "2027-01-12T11:00:00Z")
        self.assertFails(scenario, "a period cap of the agreement")

    def test_one_statement_for_the_whole_term(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            per_message(terms, ledger)
            del terms["rates"][0]["settle"]["statement_period"]

        scenario = self.scenario(change)
        opened = scenario.open()
        scenario.charge(opened, "2027-01-12T09:00:00Z")
        scenario.charge(opened, "2027-01-19T08:59:59Z")
        self.assertPasses(scenario)
        scenario.open("2027-01-20T09:00:00Z")
        self.assertFails(scenario, "the service has an open event in this statement period already")

    def test_an_event_about_a_statement_is_not_checked(self) -> None:
        scenario = self.scenario(per_message)
        scenario.charge(scenario.open(), "2027-01-12T09:00:00Z")
        scenario.event("silence", "registry", "2027-01-20T08:00:00Z")
        self.assertFails(scenario, "cannot check an event about a statement (open issue 5)")


class Pointers(Case):
    def test_an_accept_that_points_to_an_event(self) -> None:
        scenario = self.scenario()
        opened = scenario.open()
        scenario.event("accept", "client", CHARGED, charge_hash=opened["document_hash"])
        self.assertFails(scenario, "charge_hash does not name a registered charge")

    def test_a_note_that_points_to_the_terms(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED, event_hash=scenario.terms["document_hash"])
        self.assertFails(scenario, "event_hash does not name a registered event")

    def test_a_decide_that_points_to_an_open(self) -> None:
        scenario = self.scenario(with_dispute)
        opened = scenario.open()
        scenario.event("decide", "arbiter", CHARGED, event_hash=opened["document_hash"], amount="0", body_hash=BODY)
        self.assertFails(scenario, "event_hash does not name a contest")

    def test_an_event_under_a_version_that_is_not_in_force(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED, terms_hash="ab" * 32)
        self.assertFails(scenario, "terms_hash names no registered Terms version")


class Silence(Case):
    """The acceptance deadline and the `silence` record."""

    def test_an_accept_one_second_before_the_deadline(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        scenario.event("accept", "client", "2027-01-15T13:40:04Z", charge_hash=charge["document_hash"])
        self.assertPasses(scenario)

    def test_an_accept_in_the_second_of_the_deadline(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        scenario.event("accept", "client", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        self.assertFails(scenario, "a silence record of the registry is due since 2027-01-15T13:40:05Z")

    def test_a_contest_in_the_second_of_the_deadline(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        scenario.event("contest", "client", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"], body_hash=BODY)
        self.assertFails(scenario, "a silence record of the registry is due")

    def test_a_silence_record_before_the_deadline(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        scenario.event("silence", "registry", "2027-01-15T13:40:04Z", charge_hash=charge["document_hash"])
        self.assertFails(scenario, "registered before the acceptance deadline")

    def test_an_accept_after_the_silence_record(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        scenario.event("accept", "client", "2027-01-15T14:00:00Z", charge_hash=charge["document_hash"])
        self.assertFails(scenario, "the charge is accepted, not pending")

    def test_a_contest_after_the_silence_record(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        scenario.event("contest", "client", "2027-01-15T14:00:00Z", charge_hash=charge["document_hash"], body_hash=BODY)
        self.assertFails(scenario, "the charge is accepted, not pending")

    def test_a_silence_record_for_an_accepted_charge(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        scenario.event("accept", "client", "2027-01-13T07:15:02Z", charge_hash=charge["document_hash"])
        scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        self.assertFails(scenario, "the charge is accepted, not pending")

    def test_another_document_before_the_silence_record(self) -> None:
        scenario = self.scenario()
        scenario.job()
        scenario.event("note", "provider", "2027-01-16T10:00:00Z")
        self.assertFails(scenario, "a silence record of the registry is due")

    def test_a_silence_record_that_a_party_signs(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        record = scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        record["signatures"][0]["proof"]["signature"] = osa.sign_document(scenario.ledger.keys["provider"], record["document_hash"])
        scenario.seal(record)
        self.assertFails(scenario, "the registry proof is not valid")

    def test_a_silence_record_signed_with_the_registration_marker(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        record = scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        record["signatures"][0]["proof"]["signature"] = osa.sign_registration(scenario.ledger.keys["registry"], record["document_hash"])
        scenario.seal(record)
        self.assertFails(scenario, "the registry proof is not valid")

    def test_a_silence_record_that_a_party_issues(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        scenario.event("silence", "provider", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        self.assertFails(scenario, "issued_by")

    def test_a_charge_rejected_by_silence_counts_as_zero_and_frees_its_open(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms["rates"][0]["settle"]["on_silence"] = "reject"

        scenario = self.scenario(change)
        charge = scenario.job()
        scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        scenario.charge(scenario.ledger.records[1], "2027-01-15T14:00:00Z")
        self.assertPasses(scenario)

    def test_the_provider_contests_a_rejection_by_silence(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            with_dispute(terms, ledger)
            terms["rates"][0]["settle"]["on_silence"] = "reject"

        scenario = self.scenario(change)
        charge = scenario.job()
        scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        contest = scenario.event("contest", "provider", "2027-01-15T15:00:00Z", charge_hash=charge["document_hash"], body_hash=BODY)
        scenario.event("note", "client", "2027-01-16T10:00:00Z", event_hash=contest["document_hash"], body_hash=BODY)
        scenario.event("decide", "arbiter", "2027-01-16T11:00:00Z", event_hash=contest["document_hash"], amount="9000000", body_hash=BODY)
        self.assertPasses(scenario)

    def test_the_provider_contests_a_pending_charge(self) -> None:
        scenario = self.scenario(with_dispute)
        charge = scenario.job()
        scenario.event("contest", "provider", "2027-01-13T09:20:14Z", charge_hash=charge["document_hash"], body_hash=BODY)
        self.assertFails(scenario, "only a charge that was rejected by silence")

    def test_a_clock_change(self) -> None:
        def change(terms: dict, ledger: build.Ledger) -> None:
            terms.update({"offer_expires_at": "2027-03-26T08:00:00Z", "effective_at": "2027-03-26T08:00:00Z"})
            terms["term"].update({"starts_at": "2027-03-26T08:00:00Z", "ends_at": "2027-04-10T08:00:00Z"})
            terms["rates"][0]["settle"]["acceptance_period"] = {"unit": "day", "count": 1}
            del terms["rates"][0]["delivery_period"]

        # 03:30 in Kyiv on 27 March. On 28 March the clock goes from 03:00 to 04:00, so the deadline is 04:30.
        scenario = self.scenario(change, registered_at="2027-03-26T07:00:00Z")
        charge = scenario.charge(scenario.open("2027-03-26T09:00:00Z"), "2027-03-27T01:30:00Z")
        scenario.event("silence", "registry", "2027-03-28T00:30:00Z", charge_hash=charge["document_hash"])
        self.assertFails(scenario, "registered before the acceptance deadline")
        scenario.ledger.records.pop()
        scenario.event("accept", "client", "2027-03-28T01:29:59Z", charge_hash=charge["document_hash"])
        self.assertPasses(scenario)


class Disputes(Case):
    def dispute(self) -> tuple[Scenario, dict, dict]:
        scenario = self.scenario(with_dispute)
        charge = scenario.job()
        contest = scenario.event("contest", "client", "2027-01-13T09:20:14Z", charge_hash=charge["document_hash"], body_hash=BODY)
        return scenario, charge, contest

    def test_a_decision(self) -> None:
        scenario, _, contest = self.dispute()
        scenario.event("note", "provider", "2027-01-14T16:05:31Z", event_hash=contest["document_hash"], body_hash=BODY)
        scenario.event("decide", "arbiter", "2027-01-15T11:30:47Z", event_hash=contest["document_hash"], amount="9000000", body_hash=BODY)
        self.assertPasses(scenario)

    def test_a_decision_with_a_proof_of_a_key_that_is_not_the_key_of_the_arbiter(self) -> None:
        """With each method that the arbiter can have. The second name is the key that makes the proofs of the arbiter."""
        signers = {
            "ed25519": ("arbiter", {}),
            "nep413": ("arbiter", {"nep413_roles": ("arbiter",)}),
            "attested": ("sso", {"attesters": {"arbiter": "sso"}}),
        }
        for method, (signer, options) in signers.items():
            with self.subTest(method=method):
                scenario = self.scenario(with_dispute, **options)
                self.assertEqual(scenario.terms["document"]["dispute"]["arbiter"]["method"], method)
                charge = scenario.job()
                contest = scenario.event("contest", "client", "2027-01-13T09:20:14Z", charge_hash=charge["document_hash"], body_hash=BODY)
                decision = {"event_hash": contest["document_hash"], "amount": "9000000", "body_hash": BODY}
                scenario.event("decide", "arbiter", "2027-01-15T11:30:47Z", **decision)
                self.assertPasses(scenario)
                scenario.ledger.records.pop()
                scenario.ledger.keys[signer] = scenario.ledger.keys["client"]
                scenario.event("decide", "arbiter", "2027-01-15T11:30:47Z", **decision)
                self.assertFails(scenario, "record 5: the arbiter proof is not valid")

    def test_a_decision_before_the_answer(self) -> None:
        scenario, _, contest = self.dispute()
        scenario.event("note", "client", "2027-01-14T10:00:00Z", event_hash=contest["document_hash"], body_hash=BODY)
        scenario.event("decide", "arbiter", "2027-01-15T09:20:13Z", event_hash=contest["document_hash"], amount="9000000", body_hash=BODY)
        self.assertFails(scenario, "the arbiter decides before the answer and before the response deadline")
        scenario.ledger.records.pop()
        scenario.event("decide", "arbiter", "2027-01-15T09:20:14Z", event_hash=contest["document_hash"], amount="9000000", body_hash=BODY)
        self.assertPasses(scenario)

    def test_an_award_above_the_charge(self) -> None:
        scenario, _, contest = self.dispute()
        scenario.event("decide", "arbiter", "2027-01-15T11:30:47Z", event_hash=contest["document_hash"], amount="999000000", body_hash=BODY)
        self.assertFails(scenario, "the awarded amount is above the amount of the charge")

    def test_a_second_decision(self) -> None:
        scenario, _, contest = self.dispute()
        scenario.event("decide", "arbiter", "2027-01-15T11:30:47Z", event_hash=contest["document_hash"], amount="9000000", body_hash=BODY)
        scenario.event("decide", "arbiter", "2027-01-15T11:40:00Z", event_hash=contest["document_hash"], amount="15000000", body_hash=BODY)
        self.assertFails(scenario, "the dispute is closed")

    def test_a_decision_in_the_second_of_the_deadline(self) -> None:
        scenario, _, contest = self.dispute()
        scenario.event("decide", "arbiter", "2027-01-18T09:20:14Z", event_hash=contest["document_hash"], amount="9000000", body_hash=BODY)
        self.assertFails(scenario, "a no_decision record of the registry is due since 2027-01-18T09:20:14Z")

    def test_a_no_decision_record(self) -> None:
        scenario, _, contest = self.dispute()
        scenario.event("no_decision", "registry", "2027-01-18T09:20:13Z", event_hash=contest["document_hash"])
        self.assertFails(scenario, "registered before the decision deadline")
        scenario.ledger.records.pop()
        scenario.event("no_decision", "registry", "2027-01-18T09:20:14Z", event_hash=contest["document_hash"])
        self.assertPasses(scenario)
        scenario.event("decide", "arbiter", "2027-01-18T10:00:00Z", event_hash=contest["document_hash"], amount="9000000", body_hash=BODY)
        self.assertFails(scenario, "the dispute is closed")

    def test_a_contest_with_no_arbiter_rejects_the_charge(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        scenario.event("contest", "client", "2027-01-13T09:20:14Z", charge_hash=charge["document_hash"], body_hash=BODY)
        scenario.charge(scenario.ledger.records[1], "2027-01-13T10:00:00Z")
        self.assertPasses(scenario)


class LateAndEnd(Case):
    def test_a_late_unit_and_an_end_with_no_notice(self) -> None:
        scenario = self.scenario()
        opened = scenario.open()
        scenario.event("late", "registry", DELIVERY_DEADLINE, event_hash=opened["document_hash"])
        scenario.charge(opened, "2027-01-13T10:00:00Z")
        scenario.event("end", "client", "2027-01-13T11:00:00Z")
        self.assertPasses(scenario)
        scenario.open("2027-01-13T11:00:00Z")
        self.assertFails(scenario, "the agreement has ended")

    def test_a_late_unit_with_an_accepted_charge_gives_no_end_at_once(self) -> None:
        scenario = self.scenario(cap_of("60000000"))
        opened = scenario.open()
        scenario.event("late", "registry", DELIVERY_DEADLINE, event_hash=opened["document_hash"])
        charge = scenario.charge(opened, "2027-01-13T10:00:00Z")
        scenario.event("accept", "client", "2027-01-13T10:30:00Z", charge_hash=charge["document_hash"])
        scenario.event("end", "client", "2027-01-13T11:00:00Z")
        scenario.open("2027-01-14T10:59:59Z")
        self.assertPasses(scenario)

    def test_a_late_record_before_the_deadline(self) -> None:
        scenario = self.scenario()
        opened = scenario.open()
        scenario.event("late", "registry", "2027-01-13T08:06:00Z", event_hash=opened["document_hash"])
        self.assertFails(scenario, "registered before the delivery deadline")

    def test_a_late_record_for_a_unit_with_a_charge(self) -> None:
        scenario = self.scenario()
        scenario.job()
        scenario.event("late", "registry", DELIVERY_DEADLINE, event_hash=scenario.ledger.records[1]["document_hash"])
        self.assertFails(scenario, "a charge for the unit is registered")

    def test_a_late_record_for_a_cancelled_open(self) -> None:
        scenario = self.scenario()
        opened = scenario.open()
        scenario.event("cancel", "provider", "2027-01-12T08:00:00Z", event_hash=opened["document_hash"])
        scenario.event("note", "client", "2027-01-13T09:00:00Z")
        self.assertPasses(scenario)
        scenario.event("late", "registry", "2027-01-13T09:00:00Z", event_hash=opened["document_hash"])
        self.assertFails(scenario, "the open event is cancelled")

    def test_a_charge_in_the_second_of_the_delivery_deadline(self) -> None:
        scenario = self.scenario()
        scenario.charge(scenario.open(), DELIVERY_DEADLINE)
        self.assertFails(scenario, "a late record of the registry is due since 2027-01-13T08:06:01Z")

    def test_an_end_with_notice(self) -> None:
        scenario = self.scenario()
        scenario.event("end", "provider", "2027-01-12T09:00:00Z")
        scenario.open("2027-01-13T08:59:59Z")
        self.assertPasses(scenario)
        scenario.ledger.records.pop()
        scenario.open("2027-01-13T09:00:00Z")
        self.assertFails(scenario, "the agreement has ended")

    def test_a_dormant_record(self) -> None:
        scenario = self.scenario()
        scenario.event("dormant", "registry", "2027-01-18T07:59:59Z")
        self.assertFails(scenario, "registered before the end of the dormancy period")
        scenario.ledger.records.pop()
        scenario.event("note", "client", DORMANCY_DEADLINE)
        self.assertFails(scenario, "a dormant record of the registry is due since 2027-01-18T08:00:00Z")
        scenario.ledger.records.pop()
        scenario.event("dormant", "registry", DORMANCY_DEADLINE)
        self.assertPasses(scenario)
        scenario.open("2027-01-18T09:00:00Z")
        self.assertFails(scenario, "the agreement has ended")

    def test_the_records_of_the_registry_come_in_the_order_of_their_deadlines(self) -> None:
        scenario = self.scenario(cap_of("60000000"))
        first = scenario.charge(scenario.open("2027-01-12T09:00:00Z"), "2027-01-12T10:00:00Z")
        second = scenario.charge(scenario.open("2027-01-12T10:30:00Z"), "2027-01-12T11:00:00Z")
        scenario.event("silence", "registry", "2027-01-15T12:00:00Z", charge_hash=second["document_hash"])
        self.assertFails(scenario, "a silence record with an earlier deadline is due first")
        scenario.ledger.records.pop()
        scenario.event("silence", "registry", "2027-01-15T12:00:00Z", charge_hash=first["document_hash"])
        scenario.event("silence", "registry", "2027-01-15T12:00:00Z", charge_hash=second["document_hash"])
        self.assertPasses(scenario)


class Schema(unittest.TestCase):
    """Rules that the schema states."""

    def event(self, **members) -> dict:
        document = {"spec": "osa", "spec_version": "0.1", "type": "event", "agreement_id": AGREEMENT,
                    "event_id": "00000000-0000-4000-8000-000000000001", "terms_hash": "ab" * 32,
                    "kind": "note", "issued_by": "client", "issued_at": OPENED, "extensions": {}}
        document.update(members)
        return document

    def terms(self) -> dict:
        return build.audit_terms(build.Ledger(AGREEMENT), "ab" * 32)

    def assertRefused(self, document: dict, definition: str) -> None:
        with self.assertRaises(verify.Failure, msg=document):
            verify.validate(document, definition)

    def test_events_that_pass(self) -> None:
        good = [
            self.event(),
            self.event(kind="open", issued_by="provider", service="site_audit"),
            self.event(kind="open", issued_by="provider", service="site_audit", scheduled_at=MONDAY_1),
            self.event(kind="accept", charge_hash=BODY),
            self.event(kind="accept"),
            self.event(kind="contest", charge_hash=BODY, body_hash=BODY),
            self.event(kind="decide", issued_by="arbiter", event_hash=BODY, amount="0", body_hash=BODY),
            self.event(kind="cancel", issued_by="provider", charge_hash=BODY),
            self.event(kind="cancel", issued_by="provider", event_hash=BODY),
            self.event(kind="end"),
            self.event(kind="silence", issued_by="registry", charge_hash=BODY),
            self.event(kind="no_decision", issued_by="registry", event_hash=BODY),
            self.event(kind="late", issued_by="registry", event_hash=BODY),
            self.event(kind="late", issued_by="registry", service="site_audit", scheduled_at=MONDAY_1),
            self.event(kind="dormant", issued_by="registry"),
            self.event(extensions={"example.com": {"list": [1, "a", True, {"deep": 0}]}}),
        ]
        for document in good:
            verify.validate(document, "event")

    def test_events_that_fail(self) -> None:
        bad = [
            self.event(kind="open", issued_by="provider", service="site_audit", charge_hash=BODY),
            self.event(kind="open", issued_by="provider", service="site_audit", event_hash=BODY),
            self.event(kind="open", issued_by="provider"),
            self.event(kind="open", issued_by="client", service="site_audit"),
            self.event(kind="end", charge_hash=BODY),
            self.event(kind="end", event_hash=BODY),
            self.event(kind="accept", event_hash=BODY),
            self.event(kind="accept", charge_hash=BODY, service="site_audit"),
            self.event(kind="accept", charge_hash=BODY, scheduled_at=MONDAY_1),
            self.event(kind="accept", charge_hash=BODY, amount="1"),
            self.event(kind="contest", charge_hash=BODY),
            self.event(kind="contest", event_hash=BODY, body_hash=BODY),
            self.event(kind="decide", issued_by="arbiter", event_hash=BODY, body_hash=BODY),
            self.event(kind="cancel", issued_by="provider"),
            self.event(kind="note", issued_by="registry"),
            self.event(kind="note", scheduled_at=MONDAY_1),
            self.event(kind="silence", issued_by="client", charge_hash=BODY),
            self.event(kind="silence", issued_by="registry", event_hash=BODY),
            self.event(kind="no_decision", issued_by="registry"),
            self.event(kind="no_decision", issued_by="arbiter", event_hash=BODY),
            self.event(kind="late", issued_by="registry"),
            self.event(kind="late", issued_by="registry", charge_hash=BODY),
            self.event(kind="late", issued_by="registry", service="site_audit"),
            self.event(kind="late", issued_by="registry", scheduled_at=MONDAY_1),
            self.event(kind="late", issued_by="registry", event_hash=BODY, service="site_audit", scheduled_at=MONDAY_1),
            self.event(kind="late", issued_by="registry", event_hash=BODY, scheduled_at=MONDAY_1),
            self.event(kind="late", issued_by="provider", event_hash=BODY),
            self.event(kind="dormant", issued_by="registry", charge_hash=BODY),
            self.event(kind="dormant", issued_by="provider"),
            self.event(kind="expire", issued_by="registry"),
            self.event(charge_hash=BODY, event_hash=BODY),
            self.event(extensions={"x": None}),
            self.event(extensions={"x": 1.5}),
            self.event(extensions={"x": -1}),
            self.event(extensions={"x": [2**53]}),
            self.event(issued_at="2027-01-11T08:06:01+02:00"),
            self.event(unknown=1),
        ]
        for document in bad:
            self.assertRefused(document, "event")

    def test_terms(self) -> None:
        verify.validate(self.terms(), "terms")

        def changed(change) -> dict:
            document = self.terms()
            change(document)
            return document

        bad = [
            changed(lambda t: t["parties"]["client"].update(nickname="alice")),
            changed(lambda t: t.update(version=2**53)),
            changed(lambda t: t["rates"][0].update(schedule_rrule="FREQ=DAILY;COUNT=3")),
            changed(lambda t: t["rates"][0].update(schedule_rrule="UNTIL=20270301T000000Z;FREQ=DAILY")),
            changed(lambda t: (t["rates"][0]["settle"].update(mode="statement"), t["term"].pop("ends_at"))),
            changed(lambda t: t["rates"][0]["settle"].update(statement_period={"unit": "week", "count": 1})),
            changed(lambda t: t["limits"].update(period_caps=[])),
            changed(lambda t: t["parties"]["client"].update(id="")),
            changed(lambda t: t.update(previous_hash="ab" * 32)),
        ]
        for document in bad:
            self.assertRefused(document, "terms")
        one_statement = changed(lambda t: t["rates"][0]["settle"].update(mode="statement"))
        verify.validate(one_statement, "terms")

    def test_the_members_of_a_registration(self) -> None:
        _, output = build.single_job()
        first, second = output["records"][:2]
        verify.validate(first, "record")
        verify.validate(second, "record")
        self.assertNotIn("previous_hash", first["registration"])
        self.assertIn("previous_hash", second["registration"])
        for change in (
            lambda r: r.pop("hash"),
            lambda r: r.pop("registered_at"),
            lambda r: r.pop("proof"),
            lambda r: r.update(proof={}),
            lambda r: r.update(hash="AB" * 32),
            lambda r: r.update(previous_hash="ab" * 31),
            lambda r: r.update(sequence=2),
            lambda r: r.update(signatures_hash="ab" * 32),
            lambda r: r.update(signature=r["proof"]["signature"]),
            lambda r: r.update(method="ed25519"),
        ):
            record = copy.deepcopy(second)
            change(record["registration"])
            self.assertRefused(record, "record")

    def test_the_names_of_methods(self) -> None:
        def named(name) -> dict:
            document = self.terms()
            document["parties"]["client"] = {"id": "alice", "method": name}
            return document

        for name in ("example.com/wallet", "a/b", "0/0", "example.com/v2/near-account_x", "a.b-c_d/e.f-g_h/i", "x" * 62 + "/y"):
            verify.validate(named(name), "terms")
        bad = ("", "wallet", "secp256k1", "osa", "attest", "Example.com/wallet", "example.com/Wallet", "/wallet", "example.com/", "-a/b", ".a/b", "a b/c")
        # A part of the name that does not start and end with a letter or a digit, or that has no character.
        bad_parts = ("example.com//", "example.com//wallet", "example.com/wallet/", "example.com/.", "example.com/../wallet", "example.com/wallet/..")
        bad_parts += ("a/-", "a/_b", "a/b_", "a/b.", "a./b", "_/a")
        for name in (*bad, *bad_parts, "a/b\n", "x" * 63 + "/y", ["ed25519"], 1):
            self.assertRefused(named(name), "terms")

    def test_the_object_of_each_role(self) -> None:
        def roles(document: dict) -> tuple:
            return document["parties"]["client"], document["parties"]["provider"], document["dispute"]["arbiter"], document["registry"]

        def terms() -> dict:
            document = self.terms()
            with_dispute(document, build.Ledger(AGREEMENT))
            return document

        verify.validate(terms(), "terms")
        changes = (
            lambda h: h.pop("id"),
            lambda h: h.pop("method"),
            lambda h: h.pop("key"),
            lambda h: h.update(key="ed25519:" + h["key"]),
            lambda h: h.update(key=h["key"] + "\n"),
            lambda h: h.update(public_key=h["key"]),
            lambda h: h.update(signature_schemes=["nep413"]),
            lambda h: h.update(methods=["ed25519"]),
        )
        for index in range(4):
            for change in changes:
                document = terms()
                change(roles(document)[index])
                self.assertRefused(document, "terms")
            document = terms()
            holder = roles(document)[index]
            del holder["key"]
            holder.update(method=LAYER_METHOD, account="alice.example", options={"list": [1, "a", True]})
            verify.validate(document, "terms")
            for value in (None, 1.5, -1, {"x": None}):
                holder["options"] = value
                self.assertRefused(document, "terms")

    def test_the_object_of_a_role_with_the_method_attested(self) -> None:
        def attested(document: dict, path: tuple[str, ...], **members) -> dict:
            holder = document
            for name in path[:-1]:
                holder = holder[name]
            attester = {"id": "sso.example", "method": "ed25519", "key": document["registry"]["key"]}
            holder[path[-1]] = {"id": "alice", "method": "attested", "attester": attester, **members}
            return document

        def terms() -> dict:
            document = self.terms()
            with_dispute(document, build.Ledger(AGREEMENT))
            return document

        for path in (("parties", "client"), ("parties", "provider"), ("dispute", "arbiter")):
            verify.validate(attested(terms(), path), "terms")
            document = attested(terms(), path)
            holder = document[path[0]][path[1]]
            holder["attester"].update(method=LAYER_METHOD, account="alice.example")
            del holder["attester"]["key"]
            verify.validate(document, "terms")
            for change in (
                lambda h: h.pop("attester"),
                lambda h: h.update(attester="registry"),
                lambda h: h.update(attester={}),
                lambda h: h.update(key=h["attester"]["key"]),
                lambda h: h.update(attester_id="sso.example"),
                lambda h: h["attester"].pop("id"),
                lambda h: h["attester"].pop("method"),
                lambda h: h["attester"].pop("key"),
                lambda h: h["attester"].update(note="x"),
                lambda h: h["attester"].update(method="attested"),
                lambda h: h["attester"].update(method="attested", attester=copy.deepcopy(h["attester"])),
            ):
                document = attested(terms(), path)
                change(document[path[0]][path[1]])
                self.assertRefused(document, "terms")
        self.assertRefused(attested(terms(), ("registry",)), "terms")

    def test_a_proof_of_the_method_attested(self) -> None:
        _, output = build.attested_client()
        proof = output["records"][0]["signatures"][0]["proof"]
        verify.validate(proof, "attested_proof")
        verify.validate({**proof, "attester_proof": {"transaction": "abc"}}, "attested_proof")
        for bad in (
            {},
            {"evidence_hash": proof["evidence_hash"]},
            {"attester_proof": proof["attester_proof"]},
            {**proof, "evidence_hash": "AB" * 32},
            {**proof, "evidence_hash": "ab" * 31},
            {**proof, "attester_proof": {}},
            {**proof, "attester_proof": "abc"},
            {**proof, "attester_signature": "abc"},
            {**proof, "signature": proof["attester_proof"]["signature"]},
        ):
            self.assertRefused(bad, "attested_proof")

    def test_the_evidence(self) -> None:
        _, output = build.attested_client()
        evidence = next(iter(output["evidence"].values()))
        verify.validate(evidence, "evidence")
        verify.validate({**evidence, "role": "arbiter", "extensions": {"example.com": {"address": "203.0.113.7"}}}, "evidence")
        changes = (
            *(lambda e, name=name: e.pop(name) for name in evidence),
            lambda e: e.update(salt="0" * 31),
            lambda e: e.update(salt="G" * 32),
            lambda e: e.update(document_hash="ab" * 31),
            lambda e: e.update(role="registry"),
            lambda e: e.update(id=""),
            lambda e: e.update(authenticated_by=[]),
            lambda e: e.update(authenticated_by="password"),
            lambda e: e.update(authenticated_by=["password", "password"]),
            lambda e: e.update(authenticated_by=[""]),
            lambda e: e.update(approved_at="2027-01-11T07:49:40+02:00"),
            lambda e: e.update(extensions={"x": None}),
            lambda e: e.update(address="203.0.113.7"),
        )
        for change in changes:
            changed = copy.deepcopy(evidence)
            change(changed)
            self.assertRefused(changed, "evidence")

    def test_the_proofs_of_a_record(self) -> None:
        _, output = build.single_job()
        record = copy.deepcopy(output["records"][1])
        verify.validate(record, "record")
        record["signatures"][0]["proof"] = {"transaction": "abc", "block": {"number": 7, "hash": "ab" * 32}}
        record["registration"]["proof"] = {"transaction": "def"}
        verify.validate(record, "record")
        for change in (
            lambda r: r["signatures"][0].pop("proof"),
            lambda r: r["signatures"][0].update(proof={}),
            lambda r: r["signatures"][0].update(proof="abc"),
            lambda r: r["signatures"][0].update(proof={"x": None}),
            lambda r: r["signatures"][0].update(proof={"x": 1.5}),
            lambda r: r["signatures"][0].update(signature="abc"),
            lambda r: r["signatures"][0].update(signature_scheme="nep413"),
            lambda r: r["signatures"][0].update(method="ed25519"),
            lambda r: r["registration"].update(proof={"x": None}),
            lambda r: r.update(method="ed25519"),
            lambda r: r.update(signatures_hash="ab" * 32),
        ):
            changed = copy.deepcopy(record)
            change(changed)
            self.assertRefused(changed, "record")

    def test_a_proof_of_the_method_ed25519(self) -> None:
        _, output = build.single_job()
        proof = output["records"][1]["signatures"][0]["proof"]
        verify.validate(proof, "ed25519_proof")
        for bad in (
            {},
            {"signature": "ed25519:" + proof["signature"]},
            {"signature": proof["signature"] + "\n"},
            {"signature": proof["signature"][:63]},
            {"signature": proof["signature"], "note": "x"},
            {"signature": proof["signature"], "signature_scheme": "nep413"},
        ):
            self.assertRefused(bad, "ed25519_proof")

    def test_the_object_of_a_role_with_the_method_nep413(self) -> None:
        def terms(*path: str, **members) -> dict:
            document = self.terms()
            with_dispute(document, build.Ledger(AGREEMENT))
            holder = document
            for name in path:
                holder = holder[name]
            holder.update(method="nep413", **members)
            return document

        def holder_of(document: dict, path: tuple[str, ...]) -> dict:
            holder = document
            for name in path:
                holder = holder[name]
            return holder

        for path in (("parties", "client"), ("parties", "provider"), ("dispute", "arbiter"), ("registry",)):
            verify.validate(terms(*path), "terms")
            verify.validate(terms(*path, id="alice.near"), "terms")
            for change in (
                lambda h: h.pop("key"),
                lambda h: h.update(key="ed25519:" + h["key"]),
                lambda h: h.update(key=h["key"] + "\n"),
                lambda h: h.update(public_key=h["key"]),
                lambda h: h.update(account="alice.near"),
                lambda h: h.update(attester={"id": "sso.example", "method": "ed25519", "key": h["key"]}),
            ):
                document = terms(*path)
                change(holder_of(document, path))
                self.assertRefused(document, "terms")
        with_an_attester = self.terms()
        attester = {"id": "sso.example", "method": "nep413", "key": with_an_attester["registry"]["key"]}
        with_an_attester["parties"]["client"] = {"id": "alice", "method": "attested", "attester": attester}
        verify.validate(with_an_attester, "terms")
        attester["account"] = "sso.near"
        self.assertRefused(with_an_attester, "terms")

    def test_a_proof_of_the_method_nep413(self) -> None:
        _, output = build.nep413_client()
        proof = output["records"][0]["signatures"][0]["proof"]
        in_base64 = base64.b64encode(osa.b58decode(proof["signature"])).decode()
        verify.validate(proof, "nep413_proof")
        verify.validate({**proof, "callback_url": "https://registry.example/signed"}, "nep413_proof")
        verify.validate({**proof, "callback_url": "https://registry.example/" + "a" * 2023}, "nep413_proof")
        for bad in (
            {},
            {"callback_url": "https://registry.example/signed"},
            {"signature": "ed25519:" + proof["signature"]},
            {"signature": in_base64},
            {"signature": proof["signature"] + "\n"},
            {"signature": proof["signature"][:63]},
            {**proof, "callback_url": ""},
            {**proof, "callback_url": ["https://registry.example/signed"]},
            {**proof, "callback_url": "https://registry.example/signed here"},
            {**proof, "callback_url": "https://registry.example/signed\n"},
            {**proof, "callback_url": "https://реєстр.example/signed"},
            {**proof, "callback_url": "https://registry.example/" + "a" * 2024},
            {**proof, "nonce": "ab" * 32},
            {**proof, "recipient": "registry.example"},
            {**proof, "public_key": "ed25519:" + output["records"][0]["document"]["parties"]["client"]["key"]},
            {**proof, "account_id": "alice.near"},
        ):
            self.assertRefused(bad, "nep413_proof")

    def test_manifest_file_names(self) -> None:
        def manifest(name: str) -> dict:
            return {"salt": "0" * 32, "text": "", "files": [{"name": name, "media_type": "text/plain", "size": 0, "hash": BODY}]}

        verify.validate(manifest("audit.md"), "manifest")
        for name in ("", "a/b", "a\\b", "/etc/passwd", ".", ".."):
            self.assertRefused(manifest(name), "manifest")


class Periods(unittest.TestCase):
    def add(self, moment: str, unit: str, count: int, timezone: str, times: int = 1) -> str:
        return osa.format_moment(osa.add_period(osa.parse_moment(moment), {"unit": unit, "count": count}, timezone, times))

    def test_calendar_lengths(self) -> None:
        cases = [
            (("2027-01-12T13:40:05Z", "day", 3, "Europe/Kyiv"), "2027-01-15T13:40:05Z"),
            (("2027-01-11T08:06:01Z", "week", 1, "UTC"), "2027-01-18T08:06:01Z"),
            (("2027-01-11T08:06:01Z", "hour", 36, "Europe/Kyiv"), "2027-01-12T20:06:01Z"),
            # A day of 23 hours: the local time stays 12:00.
            (("2027-03-27T10:00:00Z", "day", 1, "Europe/Kyiv"), "2027-03-28T09:00:00Z"),
            # 03:30 does not exist on 28 March in Kyiv. The offset before the gap gives 04:30.
            (("2027-03-27T01:30:00Z", "day", 1, "Europe/Kyiv"), "2027-03-28T01:30:00Z"),
            # 03:30 occurs two times on 31 October in Kyiv. The first one counts.
            (("2027-10-30T00:30:00Z", "day", 1, "Europe/Kyiv"), "2027-10-31T00:30:00Z"),
            (("2027-01-31T09:00:00Z", "month", 1, "UTC"), "2027-02-28T09:00:00Z"),
            (("2027-01-31T09:00:00Z", "month", 2, "UTC"), "2027-03-31T09:00:00Z"),
            (("2027-01-31T09:00:00Z", "month", 1, "UTC", 2), "2027-03-31T09:00:00Z"),
            (("2028-02-29T09:00:00Z", "year", 1, "UTC"), "2029-02-28T09:00:00Z"),
        ]
        for arguments, expected in cases:
            self.assertEqual(self.add(*arguments), expected, arguments)

    def test_windows(self) -> None:
        def window(start: str, unit: str, moment: str) -> list[str]:
            bounds = osa.window_of(osa.parse_moment(start), {"unit": unit, "count": 1}, "UTC", osa.parse_moment(moment))
            return [osa.format_moment(bound) for bound in bounds]

        self.assertEqual(window("2027-01-31T00:00:00Z", "month", "2027-03-30T23:59:59Z"), ["2027-02-28T00:00:00Z", "2027-03-31T00:00:00Z"])
        self.assertEqual(window("2027-03-01T00:00:00Z", "week", "2027-03-07T23:59:59Z"), ["2027-03-01T00:00:00Z", "2027-03-08T00:00:00Z"])
        self.assertEqual(window("2027-03-01T00:00:00Z", "week", "2027-03-08T00:00:00Z"), ["2027-03-08T00:00:00Z", "2027-03-15T00:00:00Z"])


if __name__ == "__main__":
    unittest.main()
