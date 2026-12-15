#!/usr/bin/env python3
"""Tests of the verifier: record sets that must pass and record sets that must fail.

Each bad set is signed in full with the test keys, so that it fails for the rule that it breaks
and not for a signature.
"""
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


# The order of the base point of Ed25519 (RFC 8032, section 5.1).
BASE_POINT_ORDER = 2**252 + 27742317777372353535851937790883648493


def encode_point(point: osa.Point) -> bytes:
    """The 32 bytes of a point (RFC 8032, section 5.1.2): y, and the lowest bit of x in the highest bit."""
    x, y = point
    return (y | (x & 1) << 255).to_bytes(32, "little")


def key_text(data: bytes) -> str:
    return "ed25519:" + osa.b58encode(data)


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
        result = osa.multiply_point(point, BASE_POINT_ORDER)
        if osa.multiply_point(result, 4) != osa.NEUTRAL_POINT:
            break
    else:
        raise AssertionError("no point gives a result of the order 8")
    points: dict[int, list[osa.Point]] = {}
    for times in range(8):
        multiple = osa.multiply_point(result, times)
        points.setdefault(order_of(multiple), []).append(multiple)
    return points


def scheme_message(marker: bytes, hex_hash: str) -> bytes:
    """The signed message of the scheme `test`. Only these tests have this scheme."""
    return b"scheme of the tests\n" + marker + bytes.fromhex(hex_hash)


SCHEMES = {"test": scheme_message}


def schemes_of(*roles: str):
    """Terms that permit the scheme `test` for the key of each of these roles."""

    def change(terms: dict, ledger: build.Ledger) -> None:
        for role in roles:
            if role == "arbiter":
                with_dispute(terms, ledger)
            verify.key_holder(role, terms)["signature_schemes"] = ["test"]

    return change


def with_dispute(terms: dict, ledger: build.Ledger) -> None:
    terms["dispute"] = {
        "arbiter": {"id": "arbiter.example", "public_key": ledger.public_key("arbiter")},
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

    def __init__(self, folder: pathlib.Path, *changes, registered_at: str = SIGNED, schemes: dict | None = None) -> None:
        self.folder = folder
        self.schemes = schemes
        self.ledger = build.Ledger(AGREEMENT)
        self.ids = itertools.count(1)
        self.manifests: dict = {}
        document = build.audit_terms(self.ledger, "ab" * 32)
        for change in changes:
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

    def write(self, text: str | None = None) -> None:
        data = {"records": self.ledger.records, "manifests": self.manifests}
        (self.folder / "records.json").write_text(text or json.dumps(data, ensure_ascii=False), encoding="utf-8")

    def check(self) -> int:
        self.write()
        return verify.check_folder(self.folder, self.schemes)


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
        for make in (build.single_job, build.silent_acceptance):
            folder, output = make()
            text = json.dumps(output, ensure_ascii=False, indent=2) + "\n"
            self.assertEqual((folder / "records.json").read_text(encoding="utf-8"), text, folder.name)

    def test_the_documents_of_the_first_example_keep_their_hashes(self) -> None:
        _, output = build.single_job()
        self.assertEqual(
            [record["document_hash"] for record in output["records"]],
            [
                "2cf7f8444cfdb612f8272f0a33a08dd8659af371d1e6d59a055f381035beb2b7",
                "645015fc75a77636d6de76bacaa8d92032512f84fa502289889a17ad5441d930",
                "688db9428b3f739d7b8285d443dcdacf398b26de4a1bdc7f59625df18ded8fb4",
                "739d081e09617d272a52735f7bdfe012ada306bee20aa4289ba23210050192fc",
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
    """Hash, signatures, registration and the chain of registrations (section 3)."""

    def test_the_registration_hash_is_the_hash_of_three_members(self) -> None:
        scenario = self.scenario()
        note = scenario.event("note", "client", OPENED)
        first = '{"document_hash":"%s","registered_at":"%s"}' % (scenario.terms["document_hash"], SIGNED)
        first_hash = hashlib.sha256(first.encode("utf-8")).hexdigest()
        second = '{"document_hash":"%s","previous_hash":"%s","registered_at":"%s"}' % (note["document_hash"], first_hash, OPENED)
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
        scenario.terms["registration"] = scenario.ledger.registration(scenario.terms["document_hash"], SIGNED, "ab" * 32)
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
        first["registration"] = scenario.ledger.registration(first["document_hash"], "2027-01-11T08:06:02Z", scenario.terms["registration"]["hash"])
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
        registration = scenario.event("note", "client", OPENED)["registration"]
        registration["registered_at"] = "2027-01-11T08:06:02Z"
        registration["hash"] = osa.registration_hash(scenario.ledger.records[1]["document_hash"], registration["registered_at"], registration["previous_hash"])
        self.assertFails(scenario, "the registration signature is not valid")

    def test_a_changed_hash_of_a_registration(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED)["registration"]["hash"] = "ab" * 32
        self.assertFails(scenario, "the hash of the registration does not match the registration")

    def test_a_registration_with_no_previous_hash_in_the_signature(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        signed = osa.registration_hash(record["document_hash"], OPENED)
        record["registration"]["signature"] = osa.sign_registration(scenario.ledger.keys["registry"], signed)
        self.assertFails(scenario, "the registration signature is not valid")

    def test_a_registration_signed_over_the_document_hash(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["registration"]["signature"] = osa.sign_registration(scenario.ledger.keys["registry"], record["document_hash"])
        self.assertFails(scenario, "the registration signature is not valid")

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

        def check(public_key: str, signature: str, message: bytes) -> None:
            key = Ed25519PublicKey.from_public_bytes(osa.b58decode(public_key.removeprefix("ed25519:")))
            key.verify(osa.b58decode(signature.removeprefix("ed25519:")), message)

        provider = terms["parties"]["provider"]["public_key"]
        check(provider, charge["signatures"][0]["signature"], b"osa:document:" + bytes.fromhex(charge["document_hash"]))
        registration = charge["registration"]
        check(terms["registry"]["public_key"], registration["signature"], b"osa:registration:" + bytes.fromhex(registration["hash"]))

    def test_a_document_signature_with_no_marker(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["signature"] = osa.sign(scenario.ledger.keys["client"], bytes.fromhex(record["document_hash"]))
        self.assertFails(scenario, "the client signature is not valid")

    def test_a_registration_signature_with_no_marker(self) -> None:
        scenario = self.scenario()
        registration = scenario.event("note", "client", OPENED)["registration"]
        registration["signature"] = osa.sign(scenario.ledger.keys["registry"], bytes.fromhex(registration["hash"]))
        self.assertFails(scenario, "the registration signature is not valid")

    def test_a_document_signature_with_the_registration_marker(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["signature"] = osa.sign_registration(scenario.ledger.keys["client"], record["document_hash"])
        self.assertFails(scenario, "the client signature is not valid")

    def test_a_registration_signature_with_the_document_marker(self) -> None:
        scenario = self.scenario()
        registration = scenario.event("note", "client", OPENED)["registration"]
        registration["signature"] = osa.sign_document(scenario.ledger.keys["registry"], registration["hash"])
        self.assertFails(scenario, "the registration signature is not valid")

    def test_a_signature_of_another_role(self) -> None:
        scenario = self.scenario()
        record = scenario.event("note", "client", OPENED)
        record["signatures"][0]["signature"] = osa.sign_document(scenario.ledger.keys["provider"], record["document_hash"])
        self.assertFails(scenario, "the client signature is not valid")

    def test_a_changed_document(self) -> None:
        scenario = self.scenario()
        scenario.job()["document"]["amount"] = "1"
        self.assertFails(scenario, "document_hash does not match the document")

    def test_a_role_that_signs_two_times(self) -> None:
        scenario = self.scenario()
        signatures = scenario.terms["signatures"]
        signatures.insert(0, {"role": "client", "signature": scenario.terms["registration"]["signature"]})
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
            terms["dispute"]["arbiter"]["public_key"] = "ed25519:" + "z" * 44

        self.assertFails(self.scenario(change), "dispute.arbiter.public_key: an Ed25519 public key is 32 bytes long")

    def test_a_signature_that_is_not_64_bytes(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED)["signatures"][0]["signature"] = "ed25519:" + "z" * 88
        self.assertFails(scenario, "the client signature is not valid")

    def test_a_signature_that_ends_with_a_line_break(self) -> None:
        scenario = self.scenario()
        scenario.event("note", "client", OPENED)["signatures"][0]["signature"] += "\n"
        self.assertFails(scenario, "signatures/0/signature")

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
    """The key rule of section 3.2: a public key is a point of the curve, and the point does not have small order."""

    def base_point(self) -> osa.Point:
        y = 4 * pow(5, -1, osa.FIELD_PRIME) % osa.FIELD_PRIME
        return osa.decode_point(y.to_bytes(32, "little"))

    def assertOnCurve(self, point: osa.Point) -> None:
        x, y = point
        self.assertEqual((y * y - x * x) % osa.FIELD_PRIME, (1 + osa.CURVE_D * x * x * y * y) % osa.FIELD_PRIME)

    def assertKeyFails(self, data: bytes, text: str) -> None:
        with self.assertRaises(ValueError) as caught:
            osa.check_public_key(key_text(data))
        self.assertIn(text, str(caught.exception))

    def test_the_base_point_times_its_order_is_the_neutral_element(self) -> None:
        base = self.base_point()
        self.assertOnCurve(base)
        self.assertEqual(base[0] % 2, 0)
        self.assertEqual(osa.multiply_point(base, BASE_POINT_ORDER), osa.NEUTRAL_POINT)
        before = osa.multiply_point(base, BASE_POINT_ORDER - 1)
        self.assertNotEqual(before, osa.NEUTRAL_POINT)
        self.assertEqual(osa.add_points(before, base), osa.NEUTRAL_POINT)
        self.assertEqual(osa.multiply_point(base, 0), osa.NEUTRAL_POINT)
        self.assertEqual(osa.decode_point(encode_point(base)), base)

    def test_the_arithmetic_gives_the_public_key_of_the_library(self) -> None:
        # RFC 8032, section 5.1.5: the public key is the base point times a number made from the private key.
        for name in ("one", "two", "three"):
            seed = hashlib.sha256(f"key arithmetic/{name}".encode()).digest()
            digest = hashlib.sha512(seed).digest()
            number = int.from_bytes(digest[:32], "little") & (2**254 - 8) | 2**254
            public_key = key_text(encode_point(osa.multiply_point(self.base_point(), number)))
            self.assertEqual(public_key, osa.public_key_text(Ed25519PrivateKey.from_private_bytes(seed)))
            osa.check_public_key(public_key)

    def test_each_key_of_the_examples_passes(self) -> None:
        for make in (build.single_job, build.silent_acceptance):
            _, output = make()
            terms = output["records"][0]["document"]
            holders = [terms["parties"]["client"], terms["parties"]["provider"], terms["registry"]]
            if "dispute" in terms:
                holders.append(terms["dispute"]["arbiter"])
            for holder in holders:
                osa.check_public_key(holder["public_key"])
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
                    self.assertKeyFails(encode_point(point), "the public key is a point of small order")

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
                terms["dispute"]["arbiter"]["public_key"] = key

            with self.subTest(order=order):
                self.assertFails(self.scenario(change), "record 1: dispute.arbiter.public_key: the public key is a point of small order")

    def test_terms_with_a_weak_key_of_each_role(self) -> None:
        key = key_text(encode_point(small_order_points()[8][0]))
        names = {"client": "parties.client", "provider": "parties.provider", "arbiter": "dispute.arbiter", "registry": "registry"}
        for role, name in names.items():
            def change(terms: dict, ledger: build.Ledger, role: str = role) -> None:
                if role == "arbiter":
                    with_dispute(terms, ledger)
                verify.key_holder(role, terms)["public_key"] = key

            with self.subTest(role=role):
                self.assertFails(self.scenario(change), f"record 1: {name}.public_key: the public key is a point of small order")


class Schemes(Case):
    """Signature schemes of a layer (section 3.2). The verifier gets the scheme `test` from these tests."""

    def in_scheme(self, scenario: Scenario, record: dict, role: str) -> dict:
        """Make the signature of a role under a document again, in the scheme `test`."""
        item = next(item for item in record["signatures"] if item["role"] == role)
        message = scheme_message(osa.DOCUMENT_MARKER, record["document_hash"])
        item["signature"] = osa.sign(scenario.ledger.keys[role], message)
        item["signature_scheme"] = "test"
        return item

    def registration_in_scheme(self, scenario: Scenario, record: dict) -> dict:
        """Make the signature of the registry in a registration again, in the scheme `test`."""
        registration = record["registration"]
        message = scheme_message(osa.REGISTRATION_MARKER, registration["hash"])
        registration["signature"] = osa.sign(scenario.ledger.keys["registry"], message)
        registration["signature_scheme"] = "test"
        return registration

    def test_a_signature_in_a_scheme_of_the_list(self) -> None:
        scenario = self.scenario(schemes_of("client"), schemes=SCHEMES)
        self.in_scheme(scenario, scenario.event("note", "client", OPENED), "client")
        self.assertPasses(scenario)

    def test_a_signature_in_a_scheme_that_is_not_in_the_list(self) -> None:
        scenario = self.scenario(schemes_of("provider"), schemes=SCHEMES)
        self.in_scheme(scenario, scenario.event("note", "client", OPENED), "client")
        self.assertFails(scenario, "record 2: the scheme test is not in signature_schemes of the client")

    def test_a_signature_in_a_scheme_when_the_terms_have_no_list(self) -> None:
        scenario = self.scenario(schemes=SCHEMES)
        self.in_scheme(scenario, scenario.event("note", "client", OPENED), "client")
        self.assertFails(scenario, "record 2: the scheme test is not in signature_schemes of the client")

    def test_a_signature_in_the_osa_scheme_when_the_key_has_a_list(self) -> None:
        scenario = self.scenario(schemes_of("client", "provider", "arbiter", "registry"), schemes=SCHEMES)
        charge = scenario.job()
        scenario.event("accept", "client", "2027-01-13T07:15:02Z", charge_hash=charge["document_hash"])
        self.assertPasses(scenario)

    def test_terms_with_a_scheme_that_the_verifier_does_not_know(self) -> None:
        names = {"client": "parties.client", "provider": "parties.provider", "arbiter": "dispute.arbiter", "registry": "registry"}
        for role, name in names.items():
            with self.subTest(role=role):
                scenario = self.scenario(schemes_of(role))
                self.assertFails(scenario, f"record 1: {name}.signature_schemes: the script cannot check the scheme test")

    def test_the_member_with_the_bytes_of_the_osa_scheme(self) -> None:
        scenario = self.scenario(schemes_of("client"), schemes=SCHEMES)
        scenario.event("note", "client", OPENED)["signatures"][0]["signature_scheme"] = "test"
        self.assertFails(scenario, "record 2: the client signature is not valid")

    def test_the_bytes_of_a_scheme_with_no_member(self) -> None:
        scenario = self.scenario(schemes_of("client"), schemes=SCHEMES)
        del self.in_scheme(scenario, scenario.event("note", "client", OPENED), "client")["signature_scheme"]
        self.assertFails(scenario, "record 2: the client signature is not valid")

    def test_a_document_signature_of_a_scheme_made_for_a_registration(self) -> None:
        scenario = self.scenario(schemes_of("client"), schemes=SCHEMES)
        record = scenario.event("note", "client", OPENED)
        message = scheme_message(osa.REGISTRATION_MARKER, record["document_hash"])
        record["signatures"][0].update(signature=osa.sign(scenario.ledger.keys["client"], message), signature_scheme="test")
        self.assertFails(scenario, "record 2: the client signature is not valid")

    def test_terms_signed_in_a_scheme_of_their_own_list(self) -> None:
        scenario = self.scenario(schemes_of("client"), schemes=SCHEMES)
        self.in_scheme(scenario, scenario.terms, "client")
        self.assertPasses(scenario)

    def test_a_decision_of_the_arbiter_in_a_scheme_of_the_arbiter(self) -> None:
        scenario = self.scenario(schemes_of("arbiter"), schemes=SCHEMES)
        charge = scenario.job()
        contest = scenario.event("contest", "client", "2027-01-13T09:20:14Z", charge_hash=charge["document_hash"], body_hash=BODY)
        decide = scenario.event("decide", "arbiter", "2027-01-15T11:30:47Z", event_hash=contest["document_hash"], amount="9000000", body_hash=BODY)
        self.in_scheme(scenario, decide, "arbiter")
        self.assertPasses(scenario)

    def test_a_registration_signature_in_a_scheme_of_the_registry(self) -> None:
        scenario = self.scenario(schemes_of("registry"), schemes=SCHEMES)
        self.registration_in_scheme(scenario, scenario.terms)
        self.registration_in_scheme(scenario, scenario.event("note", "client", OPENED))
        self.assertPasses(scenario)

    def test_a_registration_signature_in_a_scheme_that_is_not_in_the_list(self) -> None:
        scenario = self.scenario(schemes_of("client"), schemes=SCHEMES)
        self.registration_in_scheme(scenario, scenario.event("note", "client", OPENED))
        self.assertFails(scenario, "record 2: the scheme test is not in signature_schemes of the registry")

    def test_a_registration_with_the_member_and_the_bytes_of_the_osa_scheme(self) -> None:
        scenario = self.scenario(schemes_of("registry"), schemes=SCHEMES)
        scenario.event("note", "client", OPENED)["registration"]["signature_scheme"] = "test"
        self.assertFails(scenario, "record 2: the registration signature is not valid")

    def test_a_record_of_the_registry_in_a_scheme_of_the_registry(self) -> None:
        scenario = self.scenario(schemes_of("registry"), schemes=SCHEMES)
        charge = scenario.job()
        record = scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        self.in_scheme(scenario, record, "registry")
        self.registration_in_scheme(scenario, record)
        self.assertPasses(scenario)

    def test_the_scheme_is_not_in_a_hash(self) -> None:
        scenario = self.scenario(schemes_of("client", "registry"), schemes=SCHEMES)
        record = scenario.event("note", "client", OPENED)
        hashes = (record["document_hash"], record["registration"]["hash"])
        self.in_scheme(scenario, record, "client")
        self.registration_in_scheme(scenario, record)
        scenario.event("note", "provider", OPENED)
        self.assertEqual((osa.document_hash(record["document"]), record["registration"]["hash"]), hashes)
        self.assertPasses(scenario)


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
        record["signatures"][0]["signature"] = osa.sign_document(scenario.ledger.keys["provider"], record["document_hash"])
        self.assertFails(scenario, "the registry signature is not valid")

    def test_a_silence_record_signed_with_the_registration_marker(self) -> None:
        scenario = self.scenario()
        charge = scenario.job()
        record = scenario.event("silence", "registry", ACCEPTANCE_DEADLINE, charge_hash=charge["document_hash"])
        record["signatures"][0]["signature"] = osa.sign_registration(scenario.ledger.keys["registry"], record["document_hash"])
        self.assertFails(scenario, "the registry signature is not valid")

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
            lambda r: r.pop("signature"),
            lambda r: r.update(hash="AB" * 32),
            lambda r: r.update(previous_hash="ab" * 31),
            lambda r: r.update(sequence=2),
        ):
            record = copy.deepcopy(second)
            change(record["registration"])
            self.assertRefused(record, "record")

    def test_the_names_of_signature_schemes(self) -> None:
        def listed(*names: str) -> dict:
            document = self.terms()
            document["parties"]["client"]["signature_schemes"] = list(names)
            return document

        for name in ("nep413", "a", "0", "example.com-v2_x", "x" * 64):
            verify.validate(listed(name), "terms")
        verify.validate(listed("a", "b"), "terms")
        for name in ("", "A", "Nep413", "-a", ".a", "_a", "a b", "a\n", "x" * 65, "osa", "osa-2", "osa.example"):
            self.assertRefused(listed(name), "terms")
        self.assertRefused(listed(), "terms")
        self.assertRefused(listed("a", "a"), "terms")

    def test_each_object_with_a_key_takes_a_list_of_schemes(self) -> None:
        document = self.terms()
        with_dispute(document, build.Ledger(AGREEMENT))
        for holder in (document["parties"]["client"], document["parties"]["provider"], document["dispute"]["arbiter"], document["registry"]):
            holder["signature_schemes"] = ["nep413"]
        verify.validate(document, "terms")
        document["registry"]["signature_scheme"] = "nep413"
        self.assertRefused(document, "terms")

    def test_the_scheme_of_a_signature_in_a_record(self) -> None:
        _, output = build.single_job()
        record = copy.deepcopy(output["records"][1])
        record["signatures"][0]["signature_scheme"] = "nep413"
        record["registration"]["signature_scheme"] = "nep413"
        verify.validate(record, "record")
        for change in (
            lambda r: r["signatures"][0].update(signature_scheme="osa"),
            lambda r: r["signatures"][0].update(signature_scheme=""),
            lambda r: r["registration"].update(signature_scheme="NEP413"),
            lambda r: r["signatures"][0].update(signature_schemes=["nep413"]),
            lambda r: r.update(signature_scheme="nep413"),
        ):
            changed = copy.deepcopy(record)
            change(changed)
            self.assertRefused(changed, "record")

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
