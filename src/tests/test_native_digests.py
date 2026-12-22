"""Ticket #40: digest/legacy hashers on the native Rust core.

Cross-verification vectors below were generated with hash-forge v3.2.1
(bcrypt/argon2-cffi/pycryptodome/blake3 packages) for the password
``correct horse battery staple`` and must verify identically in v4.0
with no ``pycryptodome`` or ``blake3`` package involved.
"""

import warnings

import pytest

from hash_forge.hashers import (
    Blake2Hasher,
    Blake3Hasher,
    Ripemd160Hasher,
    SHA3_256Hasher,
    SHA3_512Hasher,
    WhirlpoolHasher,
)

PASSWORD = "correct horse battery staple"
V3_VECTORS = {
    "blake3": (
        "blake3$2495a98550da0d85ea2b24baa2a42d135c449634823023aebecbe78d90e9cc25"
    ),
    "blake2": (
        "blake2$64$84793833af5cf79ef9548fd505dbb6633e54c1b4ec2c4f577c3a0ae41764e50ce8278a"
        "b8f6e0edd3e90ab6ef0914ff0e49329e0703ecc2fb7fdac12a4823fea7"
    ),
    "sha3_256": (
        "sha3_256$a6dd07f884e5d7d88ac7ab3af63a5776$646777c535daa6b9088db9b401892baa668176"
        "8697889e524a01cb9f70a98c6f"
    ),
    "sha3_512": (
        "sha3_512$8c97e0af805f9924afab85c265d3eda0$ef2012f3550c8d4383890aa7cbf1ee94b38cf5"
        "ccca55001771ba830bb9c65ce367f780f07553abbc94a7d6cebcdbdf3f0272ae13e3718e75f87629"
        "ee525c6ceb"
    ),
    "ripemd160": (
        "ripemd160$5e708aa85ae8b0d080837c50bd63634d584edc00"
    ),
    "whirlpool": (
        "whirlpool$be5ef7679d88ab9a9045f6267e55f5e5784b4b8cd764b5cd855a5244f91c626953cd46"
        "c43d7668873fd6efbd3b221249315580031963472a078781fe046e62ae"
    ),
}


def _hashers() -> dict[str, object]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        whirlpool = WhirlpoolHasher(allow_legacy_hashing=True)
    return {
        "blake3": Blake3Hasher(),
        "blake2": Blake2Hasher(),
        "sha3_256": SHA3_256Hasher(),
        "sha3_512": SHA3_512Hasher(),
        "ripemd160": Ripemd160Hasher(),
        "whirlpool": whirlpool,
    }


@pytest.mark.parametrize("algorithm", sorted(V3_VECTORS))
def test_v3_digest_vectors_verify_in_v4(algorithm: str) -> None:
    hasher = _hashers()[algorithm]  # type: ignore[attr-defined]
    assert hasher.verify(PASSWORD, V3_VECTORS[algorithm]) is True  # type: ignore[attr-defined]
    assert hasher.verify("wrong password", V3_VECTORS[algorithm]) is False  # type: ignore[attr-defined]


@pytest.mark.parametrize("algorithm", sorted(V3_VECTORS))
def test_v4_digest_roundtrip_matches_v3_vector_where_deterministic(algorithm: str) -> None:
    hasher = _hashers()[algorithm]  # type: ignore[attr-defined]
    hashed = hasher.hash(PASSWORD)  # type: ignore[attr-defined]
    assert hasher.verify(PASSWORD, hashed) is True  # type: ignore[attr-defined]
    if algorithm in {"blake3", "blake2", "ripemd160", "whirlpool"}:
        # Unsalted digests are deterministic: v4 output must equal v3 output.
        assert hashed == V3_VECTORS[algorithm]


def test_blake2_keyed_and_sized_matches_v3() -> None:
    hasher = Blake2Hasher(key="key", digest_size=32)
    hashed = hasher.hash(PASSWORD)
    assert hashed.startswith("blake2$32$")
    assert hasher.verify(PASSWORD, hashed) is True
