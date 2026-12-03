"""Offline recovery codes: canonical text, digests and single use vaults.

A code is a run of characters from a 32 symbol alphabet that leaves out the
lookalikes I, L, O and U, split into equal groups by a hyphen.  Reading a code
means normalising it first: separators and blanks go away, letters become
upper case, I and L become 1 and O becomes 0, and the result must have exactly
the width the profile asks for.  A digest is only defined over that canonical
text.  A vault holds one digest per issued code with a used flag, an expiry
second and a version.  Consuming a code walks normalise, match, state, mark and
settle; a stage that refuses stops there, marks nothing and hands back neither
an index nor a vault.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid recovery code"

ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
PROFILES = {
    "standard": {"groups": 2, "group_len": 5},
    "compact": {"groups": 2, "group_len": 4},
}
DEFAULT_PROFILE = "standard"
TTL = 86400
STAGES = ("normalize", "match", "state", "mark", "settle")
ROTATE_STAGES = ("derive", "replace", "settle")


def _digest(label, data):
    return hashlib.sha256(label + b"|" + bytes(data)).digest()


def _profile(name):
    if name not in PROFILES:
        raise ValueError(ERROR)
    return PROFILES[name]


def _chars(entry):
    return entry["groups"] * entry["group_len"]


def _profile_for_len(length):
    for name, entry in PROFILES.items():
        if _chars(entry) + entry["groups"] - 1 == length:
            return name
    raise ValueError(ERROR)


def _group(body, entry):
    width = entry["group_len"]
    parts = [body[start : start + width] for start in range(0, len(body), width)]
    return "-".join(parts)


def _fail(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    return result


def policy(profile=DEFAULT_PROFILE):
    """Report the group shape and total character count of a profile."""
    entry = _profile(profile)
    return {
        "profile": profile,
        "groups": entry["groups"],
        "group_len": entry["group_len"],
        "chars": _chars(entry),
        "separator": "-",
    }


def normalize(text, profile=DEFAULT_PROFILE):
    """Fold a written code into the one canonical spelling."""
    entry = _profile(profile)
    body = str(text)
    body = body.replace("-", "").replace(" ", "")
    body = body.upper()
    body = body.replace("I", "1").replace("L", "1").replace("O", "0")
    if len(body) != _chars(entry):
        raise ValueError(ERROR)
    for char in body:
        if char not in ALPHABET:
            raise ValueError(ERROR)
    return _group(body, entry)


def encode_code(text, profile=DEFAULT_PROFILE):
    """Write the canonical spelling of a code as bytes."""
    return normalize(text, profile).encode("ascii")


def decode_code(blob):
    """Read canonical code bytes, refusing any other spelling."""
    data = bytes(blob)
    profile = _profile_for_len(len(data))
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc
    canonical = normalize(text, profile)
    if canonical.encode("ascii") != data:
        raise ValueError(ERROR)
    return canonical


def generate(seed, count=8, profile=DEFAULT_PROFILE):
    """Derive a fixed batch of codes from a 32 byte seed."""
    entry = _profile(profile)
    raw = bytes(seed)
    if len(raw) != 32:
        raise ValueError(ERROR)
    if not 1 <= int(count) <= 32:
        raise ValueError(ERROR)
    codes = []
    for index in range(int(count)):
        stream = _digest(b"reccodes-code", raw + bytes([index]))
        body = "".join(ALPHABET[stream[position] % 32] for position in range(_chars(entry)))
        codes.append(_group(body, entry))
    return codes


def digest(code, profile=DEFAULT_PROFILE):
    """Hash the canonical spelling of a code."""
    canonical = normalize(code, profile)
    return _digest(b"reccodes-digest", canonical.encode("ascii")).hex()


def issue(seed, count=8, profile=DEFAULT_PROFILE, now=0):
    """Build a fresh vault holding one unused entry per code."""
    codes = generate(seed, count, profile)
    return {
        "profile": profile,
        "version": 1,
        "expires": int(now) + TTL,
        "entries": [{"digest": digest(code, profile), "used": False} for code in codes],
        "codes": codes,
    }


def consume(vault, code, now):
    """Spend one code, returning the vault with that entry marked used."""
    profile = str(vault["profile"])
    result = {
        "state": "rejected",
        "stage": "normalize",
        "reason": "",
        "stages": [],
        "index": None,
        "vault": None,
    }
    try:
        canonical = normalize(code, profile)
    except (TypeError, ValueError):
        return _fail(result, "normalize", "malformed_code")
    wanted = digest(canonical, profile)
    entries = [dict(item) for item in vault["entries"]]
    found = None
    for position, item in enumerate(entries):
        if item["digest"] == wanted:
            found = position
            break
    if found is None:
        return _fail(result, "match", "unknown_code")
    if entries[found]["used"]:
        return _fail(result, "state", "already_used")
    if int(now) >= int(vault["expires"]):
        return _fail(result, "state", "expired")
    entries[found]["used"] = True
    fresh = dict(vault)
    fresh["entries"] = entries
    result["state"] = "consumed"
    result["stage"] = "settle"
    result["stages"] = list(STAGES)
    result["index"] = found
    result["vault"] = fresh
    return result


def rotate(vault, seed, now, count=None):
    """Replace every entry with a freshly derived batch."""
    profile = str(vault["profile"])
    _profile(profile)
    size = int(count) if count is not None else len(vault["entries"])
    codes = generate(seed, size, profile)
    entries = [{"digest": digest(code, profile), "used": False} for code in codes]
    return {
        "state": "rotated",
        "stage": "settle",
        "stages": list(ROTATE_STAGES),
        "codes": codes,
        "vault": {
            "profile": profile,
            "version": int(vault["version"]) + 1,
            "expires": int(now) + TTL,
            "entries": entries,
            "codes": codes,
        },
    }