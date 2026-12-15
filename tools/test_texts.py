#!/usr/bin/env python3
"""Tests of the texts: each value of an example that a text quotes is a value of the examples as they are built now.

The specification, the descriptions of the methods and the pages of the examples quote hashes, signed
bytes, keys and signatures. After a change to the examples, a text must not keep an old value.
"""
import base64
import hashlib
import json
import re
import unittest

import build_example as build
import osa
import verify

ROOT = build.EXAMPLES.parent
# The Terms in section 5.10 of the specification are not the Terms of an example, and their brief is not in this repository.
BRIEF_HASH_OF_SECTION_5_10 = "9936d53ee14488da5f9c987cd8534d7022f13e1f6c3a5ca98053dd434722636a"
# The texts show the test keys of two names that have no key in the examples: the arbiter of a flow, and the provider of section 5.10.
NAMES_WITH_A_KEY_ONLY_IN_A_TEXT = ("arbiter", "writer")


def texts() -> dict[str, str]:
    paths = [ROOT / "README.md", ROOT / "CHANGELOG.md", ROOT / "spec" / "osa-0.1.md", *sorted((ROOT / "docs").glob("*.md"))]
    paths += [*sorted((ROOT / "methods").glob("*.md")), *sorted(build.EXAMPLES.glob("*/README.md"))]
    return {str(path.relative_to(ROOT)): path.read_text(encoding="utf-8") for path in paths}


def quoted(pattern: str, flags: int = 0) -> list[tuple[str, str]]:
    """Each different text that the pattern finds, with the name of its file."""
    return [(name, value) for name, text in texts().items() for value in sorted(set(re.findall(pattern, text, flags)))]


class QuotedValues(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        """Collect the text of the records, and each hash that the records have or that a reader computes from them."""
        files = [path.read_text(encoding="utf-8") for path in sorted(build.EXAMPLES.glob("*/records.json"))]
        cls.records = "\n".join(files)
        cls.hashes = {BRIEF_HASH_OF_SECTION_5_10, *re.findall(r"[0-9a-f]{64}", cls.records)}
        for file in files:
            records = json.loads(file)["records"]
            terms = records[0]["document"]
            for record in records:
                cls.hashes.add(osa.signatures_hash(record["signatures"]))
                for item in record["signatures"]:
                    method, proof = verify.role_holder(item["role"], terms)["method"], item["proof"]
                    if method == "attested":
                        cls.hashes.add(osa.attestation_hash(record["document_hash"], proof["evidence_hash"], item["role"]))
                    if method == "nep413":
                        signed = osa.nep413_proof_bytes("document", record["document_hash"], terms["registry"]["id"], proof.get("callback_url"))
                        cls.hashes.add(signed.hex())

    def is_of_an_example(self, value: str) -> bool:
        """A hash of an example, or the bytes that a key signs for such a hash: a marker and the hash, or bytes whose SHA-256 hash is signed."""
        if len(value) == 64:
            return value in self.hashes
        if len(value) % 2:
            return False
        data = bytes.fromhex(value)
        for marker in osa.MARKERS.values():
            if data.startswith(marker):
                return data[len(marker) :].hex() in self.hashes
        return hashlib.sha256(data).hexdigest() in self.hashes

    def test_each_hash_and_each_block_of_signed_bytes(self) -> None:
        values = quoted(r"(?<![0-9A-Za-z])[0-9a-f]{64,}(?![0-9A-Za-z])")
        self.assertTrue(values)
        for name, value in values:
            with self.subTest(text=name, value=value[:16]):
                self.assertTrue(self.is_of_an_example(value))

    def test_each_block_of_canonical_json(self) -> None:
        blocks = quoted(r"```text\n([\[{].*?)\n```", re.S)
        self.assertTrue(blocks)
        for name, block in blocks:
            with self.subTest(text=name, block=block[:24]):
                self.assertIn(osa.sha256_hex(block.encode()), self.hashes)

    def test_each_key_and_each_signature(self) -> None:
        only_in_a_text = {osa.public_key_text(build.test_key(name)) for name in NAMES_WITH_A_KEY_ONLY_IN_A_TEXT} | {osa.B58_ALPHABET}
        values = [(name, value) for name, value in quoted(r"(?<![0-9A-Za-z])[1-9A-HJ-NP-Za-km-z]{43,88}(?![0-9A-Za-z])") if value not in only_in_a_text]
        # A hash with no digit 0 has only characters of base58 also. The test of the hashes checks it.
        values = [(name, value) for name, value in values if not re.fullmatch("[0-9a-f]+", value)]
        self.assertTrue(values)
        for name, value in values:
            with self.subTest(text=name, value=value[:16]):
                self.assertIn(f'"{value}"', self.records)

    def test_each_signature_in_base64(self) -> None:
        values = quoted(r"(?<![0-9A-Za-z+/])[0-9A-Za-z+/]{86}==")
        self.assertTrue(values)
        for name, value in values:
            with self.subTest(text=name, value=value[:16]):
                self.assertIn(f'"{osa.b58encode(base64.b64decode(value))}"', self.records)


if __name__ == "__main__":
    unittest.main()
