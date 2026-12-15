import calendar
import datetime
import functools
import hashlib
import json
import zoneinfo

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
# The marker of each purpose of a proof (section 3.2.1). In the method `ed25519` it is the start of the signed message, and in the
# method `nep413` it is the start of the text of the message. It is not written in a record.
DOCUMENT_MARKER = b"osa:document:"
REGISTRATION_MARKER = b"osa:registration:"
ATTESTATION_MARKER = b"osa:attestation:"
MARKERS = {"document": DOCUMENT_MARKER, "registration": REGISTRATION_MARKER, "attestation": ATTESTATION_MARKER}
# The tag at the start of the bytes of a message of NEP-413. A NEAR wallet signs the SHA-256 hash of those bytes. No transaction of NEAR starts with the tag.
NEP413_TAG = 2**31 + 413
# The start of the recipient of each message of the method `nep413`. The `id` of the registry comes after it. With this start, the
# recipient is not the name of a different service that accepts messages of NEP-413.
NEP413_RECIPIENT_START = "osa:"
MAX_INTEGER = 2**53 - 1

# The curve of Ed25519 (RFC 8032, section 5.1): -x^2 + y^2 = 1 + d x^2 y^2 over the integers modulo the prime.
FIELD_PRIME = 2**255 - 19
CURVE_D = -121665 * pow(121666, -1, FIELD_PRIME) % FIELD_PRIME
SQRT_OF_MINUS_ONE = pow(2, (FIELD_PRIME - 1) // 4, FIELD_PRIME)
NEUTRAL_POINT = (0, 1)
# The order of the base point. A key that follows the key rule has this order, and so has the point R of a signature that the check accepts (methods/ed25519.md).
BASE_POINT_ORDER = 2**252 + 27742317777372353535851937790883648493
Point = tuple[int, int]

MOMENT_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
EXACT_SECONDS = {"second": 1, "minute": 60, "hour": 3600}
# No calendar unit is longer than this many seconds. The value finds a window with few steps.
LONGEST_SECONDS = {"day": 90_000, "week": 7 * 90_000, "month": 31 * 90_000, "year": 366 * 90_000}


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
        digit = B58_ALPHABET.find(char)
        if digit < 0:
            raise ValueError(f"{char!r} is not a base58 character")
        number = number * 58 + digit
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


def signatures_hash(signatures: list) -> str:
    """The hash of the list `signatures` of a record (section 3.3)."""
    return sha256_hex(canonical(signatures))


def registration_hash(doc_hash: str, signatures: list, registered_at: str, previous_hash: str | None = None) -> str:
    """The hash of the registration of a document that has this list `signatures`. The first registration of an agreement has no `previous_hash`."""
    members = {"document_hash": doc_hash, "registered_at": registered_at, "signatures_hash": signatures_hash(signatures)}
    if previous_hash is not None:
        members["previous_hash"] = previous_hash
    return document_hash(members)


def attestation_hash(doc_hash: str, evidence_hash: str, role: str) -> str:
    """The hash that the attester of a role signs, in the method `attested` (methods/attested.md)."""
    return document_hash({"document_hash": doc_hash, "evidence_hash": evidence_hash, "role": role})


def borsh_string(text: str) -> bytes:
    """A string in Borsh: the count of its UTF-8 bytes in 4 bytes, the lowest byte first, then the bytes."""
    data = text.encode("utf-8")
    return len(data).to_bytes(4, "little") + data


def nep413_signed_bytes(message: str, nonce: bytes, recipient: str, callback_url: str | None = None) -> bytes:
    """The 32 bytes that a NEAR wallet signs for a message (NEP-413): SHA-256 of the tag and of the payload in Borsh. The nonce is 32 bytes."""
    payload = borsh_string(message) + nonce + borsh_string(recipient)
    payload += b"\x00" if callback_url is None else b"\x01" + borsh_string(callback_url)
    return hashlib.sha256(NEP413_TAG.to_bytes(4, "little") + payload).digest()


def nep413_proof_bytes(purpose: str, hex_hash: str, registry_id: str, callback_url: str | None = None) -> bytes:
    """The bytes that a key signs for a hash and a purpose in the method `nep413` (methods/nep413.md). The recipient is the text `osa:` and then the `id` of the registry."""
    recipient = NEP413_RECIPIENT_START + registry_id
    return nep413_signed_bytes(MARKERS[purpose].decode() + hex_hash, bytes.fromhex(hex_hash), recipient, callback_url)


def public_key_bytes(public_key: str) -> bytes:
    """Return the 32 bytes of a public key, or raise ValueError when the text is not such a key."""
    data = b58decode(public_key)
    if len(data) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes long")
    return data


def decode_point(data: bytes) -> Point | None:
    """Decode 32 bytes to a point (x, y) of the curve by RFC 8032, section 5.1.3. None when the bytes are no point."""
    number = int.from_bytes(data, "little")
    sign, y = number >> 255, number & (2**255 - 1)
    if y >= FIELD_PRIME:
        return None
    x_squared = (y * y - 1) * pow(CURVE_D * y * y + 1, -1, FIELD_PRIME) % FIELD_PRIME
    x = pow(x_squared, (FIELD_PRIME + 3) // 8, FIELD_PRIME)
    if (x * x - x_squared) % FIELD_PRIME != 0:
        x = x * SQRT_OF_MINUS_ONE % FIELD_PRIME
    if (x * x - x_squared) % FIELD_PRIME != 0:
        return None
    if x == 0 and sign == 1:
        return None
    if x & 1 != sign:
        x = FIELD_PRIME - x
    return x, y


def _extended(point: Point) -> tuple[int, int, int, int]:
    """The point in the coordinates (X, Y, Z, T) of RFC 8032, section 5.1.4, where x = X/Z, y = Y/Z and x*y = T/Z."""
    x, y = point
    return x, y, 1, x * y % FIELD_PRIME


def _add_extended(first: tuple[int, int, int, int], second: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    """The sum of two points in those coordinates. The formula has no special case, also for a point plus itself, and it has no division."""
    x1, y1, z1, t1 = first
    x2, y2, z2, t2 = second
    a = (y1 - x1) * (y2 - x2) % FIELD_PRIME
    b = (y1 + x1) * (y2 + x2) % FIELD_PRIME
    c = 2 * t1 * t2 * CURVE_D % FIELD_PRIME
    d = 2 * z1 * z2 % FIELD_PRIME
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % FIELD_PRIME, g * h % FIELD_PRIME, f * g % FIELD_PRIME, e * h % FIELD_PRIME


def _affine(point: tuple[int, int, int, int]) -> Point:
    x, y, z, _ = point
    inverse = pow(z, -1, FIELD_PRIME)
    return x * inverse % FIELD_PRIME, y * inverse % FIELD_PRIME


def add_points(first: Point, second: Point) -> Point:
    """The sum of two points of the curve."""
    return _affine(_add_extended(_extended(first), _extended(second)))


def multiply_point(point: Point, times: int) -> Point:
    """The point added to itself `times` times. Zero times gives the neutral element."""
    result, addend = _extended(NEUTRAL_POINT), _extended(point)
    while times:
        if times & 1:
            result = _add_extended(result, addend)
        addend = _add_extended(addend, addend)
        times >>= 1
    return _affine(result)


@functools.lru_cache(maxsize=1024)
def has_base_point_order(data: bytes) -> bool:
    """True when the 32 bytes decode to a point that has the order of the base point.

    Such a point is not the neutral element, and the order times the point is the neutral
    element. The result is kept, because the records of an agreement have the same keys many times.
    """
    point = decode_point(data)
    return point is not None and point != NEUTRAL_POINT and multiply_point(point, BASE_POINT_ORDER) == NEUTRAL_POINT


def check_public_key(public_key: str) -> None:
    """Raise ValueError when the key breaks the key rule (methods/ed25519.md). The methods `ed25519` and `nep413` have this rule."""
    data = public_key_bytes(public_key)
    if decode_point(data) is None:
        raise ValueError("the public key does not decode to a point of the curve")
    if not has_base_point_order(data):
        raise ValueError("the public key does not have the order of the base point")


def public_key_text(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return b58encode(raw)


def signed_message(marker: bytes, hex_hash: str) -> bytes:
    """The bytes that a signature of the method `ed25519` covers: the marker, then the 32 bytes of the hash."""
    return marker + bytes.fromhex(hex_hash)


def sign(private_key: Ed25519PrivateKey, message: bytes) -> str:
    return b58encode(private_key.sign(message))


def sign_document(private_key: Ed25519PrivateKey, doc_hash: str) -> str:
    """The signature of a role under Terms, a Charge or an Event."""
    return sign(private_key, signed_message(DOCUMENT_MARKER, doc_hash))


def sign_registration(private_key: Ed25519PrivateKey, hex_hash: str) -> str:
    """The signature of the registry in a registration. `hex_hash` is the registration hash."""
    return sign(private_key, signed_message(REGISTRATION_MARKER, hex_hash))


def signature_is_valid(public_key: str, signature: str, message: bytes) -> bool:
    """The check of a signature of the method `ed25519` (methods/ed25519.md).

    The key and the point R have the order of the base point, the number S is less than that
    order, and the equation of RFC 8032 is true. Libraries do not agree about a signature that
    breaks one of the first three rules, so this function checks them itself. The library then
    checks the equation.
    """
    key_bytes, signature_bytes = public_key_bytes(public_key), b58decode(signature)
    if len(signature_bytes) != 64:
        return False
    point_r, number_s = signature_bytes[:32], int.from_bytes(signature_bytes[32:], "little")
    if not (has_base_point_order(key_bytes) and has_base_point_order(point_r) and number_s < BASE_POINT_ORDER):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(key_bytes).verify(signature_bytes, message)
    except InvalidSignature:
        return False
    return True


def parse_moment(text: str) -> datetime.datetime:
    return datetime.datetime.strptime(text, MOMENT_FORMAT).replace(tzinfo=datetime.timezone.utc)


def format_moment(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.timezone.utc).strftime(MOMENT_FORMAT)


def add_period(moment: datetime.datetime, period: dict, timezone: str, times: int = 1) -> datetime.datetime:
    """Add a period to a moment `times` times in one step, as section 2.4 says."""
    unit, count = period["unit"], period["count"] * times
    if unit in EXACT_SECONDS:
        return moment + datetime.timedelta(seconds=EXACT_SECONDS[unit] * count)
    zone = zoneinfo.ZoneInfo(timezone)
    local = moment.astimezone(zone)
    date = local.date()
    if unit in ("day", "week"):
        date += datetime.timedelta(days=count * (7 if unit == "week" else 1))
    else:
        month_index = date.year * 12 + date.month - 1 + count * (12 if unit == "year" else 1)
        year, month = month_index // 12, month_index % 12 + 1
        date = datetime.date(year, month, min(date.day, calendar.monthrange(year, month)[1]))
    # fold=0 gives the two rules of section 2.4: a local time that does not exist takes the offset
    # before the gap, and a local time that occurs two times is the first occurrence.
    wall = datetime.datetime.combine(date, local.time(), tzinfo=zone).replace(fold=0)
    return wall.astimezone(datetime.timezone.utc)


def window_of(start: datetime.datetime, period: dict, timezone: str, moment: datetime.datetime):
    """Return the start and the end of the repeating window that contains the moment."""
    if moment < start:
        raise ValueError("the moment is before the start of the first window")
    unit = period["unit"]
    seconds = (moment - start).total_seconds()
    longest = EXACT_SECONDS.get(unit) or LONGEST_SECONDS[unit]
    index = int(seconds // (longest * period["count"]))
    while add_period(start, period, timezone, index + 1) <= moment:
        index += 1
    return add_period(start, period, timezone, index), add_period(start, period, timezone, index + 1)
