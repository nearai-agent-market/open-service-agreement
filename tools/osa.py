import hashlib
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
KEY_PREFIX = "ed25519:"
MAX_INTEGER = 2**53 - 1


def b58encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    text = ""
    while number:
        number, remainder = divmod(number, 58)
        text = B58_ALPHABET[remainder] + text
    leading_zeros = len(data) - len(data.lstrip(b"\0"))
    return "1" * leading_zeros + text


def b58decode(text: str) -> bytes:
    number = 0
    for char in text:
        number = number * 58 + B58_ALPHABET.index(char)
    body = number.to_bytes((number.bit_length() + 7) // 8, "big")
    leading_zeros = len(text) - len(text.lstrip("1"))
    return b"\0" * leading_zeros + body


def _ordered(value, path: str):
    if isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        if not 0 <= value <= MAX_INTEGER:
            raise ValueError(f"{path}: the integer is out of range")
        return value
    if isinstance(value, list):
        return [_ordered(item, f"{path}[{index}]") for index, item in enumerate(value)]
    if isinstance(value, dict):
        names = sorted(value, key=lambda name: name.encode("utf-16-be"))
        return {name: _ordered(value[name], f"{path}.{name}") for name in names}
    raise ValueError(f"{path}: {type(value).__name__} is not allowed in an OSA document")


def canonical(value) -> bytes:
    ordered = _ordered(value, "$")
    return json.dumps(ordered, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def document_hash(document) -> str:
    return sha256_hex(canonical(document))


def registration_hash(doc_hash: str, registered_at: str) -> str:
    return document_hash({"hash": doc_hash, "registered_at": registered_at})


def public_key_text(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return KEY_PREFIX + b58encode(raw)


def sign_hash(private_key: Ed25519PrivateKey, hex_hash: str) -> str:
    return KEY_PREFIX + b58encode(private_key.sign(bytes.fromhex(hex_hash)))


def signature_is_valid(public_key: str, signature: str, hex_hash: str) -> bool:
    key = Ed25519PublicKey.from_public_bytes(b58decode(public_key.removeprefix(KEY_PREFIX)))
    try:
        key.verify(b58decode(signature.removeprefix(KEY_PREFIX)), bytes.fromhex(hex_hash))
    except InvalidSignature:
        return False
    return True
