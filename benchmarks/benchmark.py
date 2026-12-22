"""Reproducible benchmark: Python/hashlib vs the native Rust core (same algorithm).

Usage:  uv run python benchmarks/benchmark.py [--file-mb 100] [--batch 10000]
Writes nothing permanently; prints apples-to-apples comparisons.
File hashing uses a temporary file under the current directory.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import time

from hash_forge import _native


def bench(label: str, fn, repeat: int = 5) -> float:  # type: ignore[no-untyped-def]
    best = float("inf")
    for _ in range(repeat):
        start = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - start)
    print(f"{label:48s} {best * 1000:10.2f} ms")
    return best


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--file-mb", type=int, default=100)
    parser.add_argument("--batch", type=int, default=10_000)
    args = parser.parse_args()

    data = os.urandom(1024)
    print("== short digests (1 KiB, same algorithm) ==")
    bench("hashlib.sha256", lambda: hashlib.sha256(data).digest())
    bench("native sha256", lambda: _native.digest_bytes("sha256", data))
    bench("hashlib.blake2b", lambda: hashlib.blake2b(data).digest())
    bench("native blake2b", lambda: _native.blake2b_digest(data, b"", 64))
    bench("hashlib.sha3_256", lambda: hashlib.sha3_256(data).digest())
    bench("native sha3_256", lambda: _native.digest_bytes("sha3_256", data))
    bench("native blake3", lambda: _native.digest_bytes("blake3", data))

    print(f"== batch hash ({args.batch} x 4 KiB) ==")
    items = [os.urandom(4096) for _ in range(args.batch)]
    bench("python loop hashlib.sha256", lambda: [hashlib.sha256(i).digest() for i in items], repeat=3)
    bench("native hash_many_digest sha256 (rayon)", lambda: _native.hash_many_digest("sha256", items), repeat=3)
    bench("python loop hashlib.blake2b", lambda: [hashlib.blake2b(i).digest() for i in items], repeat=3)
    bench("native hash_many_blake2b (rayon)", lambda: _native.hash_many_blake2b(items, b"", 64), repeat=3)
    bench("native hash_many_digest blake3 (rayon)", lambda: _native.hash_many_digest("blake3", items), repeat=3)

    print(f"== batch verify ({args.batch} x 4 KiB) ==")
    sha_digests = _native.hash_many_digest("sha256", items)
    sha_pairs = list(zip(items, sha_digests, strict=True))
    bench(
        "python loop hashlib.sha256 verify",
        lambda: [hashlib.sha256(d).digest() == e for d, e in sha_pairs],
        repeat=3,
    )
    bench("native verify_many_digest sha256 (rayon)", lambda: _native.verify_many_digest("sha256", sha_pairs), repeat=3)

    b3_digests = _native.hash_many_digest("blake3", items)
    b3_pairs = list(zip(items, b3_digests, strict=True))
    bench("native verify_many_digest blake3 (rayon)", lambda: _native.verify_many_digest("blake3", b3_pairs), repeat=3)

    print(f"== file hashing ({args.file_mb} MiB) ==")
    path = os.path.join(os.getcwd(), ".bench-file.bin")
    with open(path, "wb") as handle:
        handle.write(os.urandom(args.file_mb * 1024 * 1024))

    def hashlib_file(alg: str) -> None:
        hasher = hashlib.new(alg)
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(64 * 1024), b""):
                hasher.update(chunk)
        hasher.digest()

    try:
        bench("hashlib.sha256 chunked file", lambda: hashlib_file("sha256"), repeat=3)
        bench("native sha256 hash_file", lambda: _native.hash_file("sha256", path, b""), repeat=3)
        bench("hashlib.blake2b chunked file", lambda: hashlib_file("blake2b"), repeat=3)
        bench("native blake2b hash_file", lambda: _native.hash_file_blake2b(path, b"", 64), repeat=3)
        bench("native blake3 hash_file (mmap+rayon)", lambda: _native.hash_file("blake3", path, b""), repeat=3)
    finally:
        os.unlink(path)

    print("== single KDF hash ==")
    pw = b"correct horse battery staple"
    salt = b"salt123456789012"
    bench("native argon2id (t=3, m=65536, p=1)", lambda: _native.argon2_hash(pw, 3, 65536, 1, 32, 16), repeat=2)
    bench("native bcrypt (rounds=12)", lambda: _native.bcrypt_hash(pw, 12), repeat=2)
    bench("native scrypt (N=32768, r=8, p=1)", lambda: _native.scrypt_derive(pw, salt, 32768, 8, 1, 64), repeat=2)
    bench("native pbkdf2_sha256 (150k)", lambda: _native.pbkdf2_derive(pw, salt, 150_000, "sha256", 32), repeat=2)
    bench(
        "hashlib pbkdf2_sha256 (150k, FIPS)",
        lambda: hashlib.pbkdf2_hmac("sha256", pw, salt, 150_000, dklen=32),
        repeat=2,
    )


if __name__ == "__main__":
    main()
