"""Public smoke tests for recovery codes."""

from __future__ import annotations

import pytest

from reccodes import (
    STAGES,
    TTL,
    consume,
    decode_code,
    digest,
    encode_code,
    generate,
    issue,
    normalize,
    policy,
    rotate,
)

SEED = bytes(range(32))


def test_policy_reports_the_code_shape() -> None:
    standard = policy()
    assert standard["profile"] == "standard"
    assert (standard["groups"], standard["group_len"]) == (2, 5)
    assert standard["chars"] == 10
    assert standard["separator"] == "-"
    compact = policy("compact")
    assert (compact["groups"], compact["group_len"]) == (2, 4)
    assert compact["chars"] == 8
    with pytest.raises(ValueError):
        policy("tiny")


def test_normalization_repairs_lookalikes_and_spacing() -> None:
    assert normalize("abcde-fghjk") == "ABCDE-FGHJK"
    assert normalize("ABCDE FGHJK") == "ABCDE-FGHJK"
    assert normalize("o1234-56789") == "01234-56789"
    assert normalize("i1234-l5678") == "11234-15678"
    with pytest.raises(ValueError):
        normalize("ABCDE-FGHJ")
    with pytest.raises(ValueError):
        normalize("ABCDE-FGHJKX")
    with pytest.raises(ValueError):
        normalize("ABCDE-FGHJU")


def test_generation_is_deterministic_and_digests_ignore_case() -> None:
    codes = generate(SEED, 3)
    assert len(codes) == 3
    assert codes == generate(SEED, 3)
    assert all(len(code) == 11 and code[5] == "-" for code in codes)
    assert len(set(codes)) == 3
    assert digest(codes[0]) == digest(codes[0].lower())
    assert digest(codes[0]) != digest(codes[1])
    compact = generate(SEED, 2, "compact")
    assert all(len(code) == 9 for code in compact)
    assert decode_code(encode_code(codes[0])) == codes[0]


def test_consumption_is_single_use_and_expires() -> None:
    vault = issue(SEED, 4, now=1000)
    code = vault["codes"][1]
    first = consume(vault, code, now=1200)
    assert first["state"] == "consumed"
    assert first["stage"] == "settle"
    assert first["stages"] == list(STAGES)
    assert first["index"] == 1
    assert first["vault"]["entries"][1]["used"] is True
    assert first["vault"]["entries"][0]["used"] is False
    again = consume(first["vault"], code, now=1300)
    assert again["state"] == "rejected"
    assert again["stage"] == "state"
    assert again["reason"] == "already_used"
    assert again["stages"] == ["normalize", "match", "state"]
    assert again["index"] is None and again["vault"] is None
    late = consume(vault, vault["codes"][2], now=1000 + TTL)
    assert late["stage"] == "state"
    assert late["reason"] == "expired"
    assert consume(vault, "ZZZZZ-ZZZZZ", now=1100)["reason"] == "unknown_code"


def test_rotation_replaces_the_batch_and_retires_old_codes() -> None:
    vault = issue(SEED, 3, now=1000)
    old = list(vault["codes"])
    rotated = rotate(vault, b"\x02" * 32, now=2000)
    assert rotated["state"] == "rotated"
    assert rotated["stages"] == ["derive", "replace", "settle"]
    assert rotated["vault"]["version"] == vault["version"] + 1
    assert len(rotated["vault"]["entries"]) == 3
    assert rotated["vault"]["expires"] == 2000 + TTL
    assert consume(rotated["vault"], old[0], now=2100)["reason"] == "unknown_code"
    assert consume(rotated["vault"], rotated["codes"][0], now=2100)["state"] == "consumed"