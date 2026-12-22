"""Reproducible benchmark: Python/hashlib vs the native Rust core.

Usage:  uv run python benchmarks/benchmark.py [--file-mb 100] [--batch 10000]
Writes nothing; prints a small table. File hashing uses a temporary file
under the current directory (never a small tmpfs).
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
    print(f"{label:45s} {best * 1000:10.2f} ms")
    return best


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--file-mb", type=int, default=100)
    parser.add_argument("--batch", type=int, default=10_000)
    args = parser.parse_args()

    data = os.urandom(1024)
    print("== short digests (1 KiB) ==")
    bench("hashlib.blake2b", lambda: hashlib.blake2b(data).digest())
    bench("hashlib.sha3_256", lambda: hashlib.sha3_256(data).digest())
    bench("native blake3", lambda: _native.digest_bytes("blake3", data))
    bench("native sha3_256", lambda: _native.digest_bytes("sha3_256", data))

    print(f"== batch ({args.batch} x 4 KiB, blake3) ==")
    items = [os.urandom(4096) for _ in range(args.batch)]
    bench("python loop hashlib.sha256", lambda: [hashlib.sha256(i).digest() for i in items], repeat=3)
    bench("native hash_many_digest (rayon)", lambda: _native.hash_many_digest("blake3", items), repeat=3)

    print(f"== file hashing ({args.file_mb} MiB) ==")
    path = os.path.join(os.getcwd(), ".bench-file.bin")
    with open(path, "wb") as handle:
        handle.write(os.urandom(args.file_mb * 1024 * 1024))

    def hashlib_file() -> None:
        hasher = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                hasher.update(chunk)
        hasher.digest()

    try:
        bench("hashlib.sha256 chunked file", hashlib_file, repeat=3)
        bench("native blake3 hash_file (mmap+rayon)", lambda: _native.hash_file("blake3", path, b""), repeat=3)
    finally:
        os.unlink(path)


if __name__ == "__main__":
    main()
