"""Streaming, binary and parallel batch hashing (native Rust core)."""

import os
import tempfile

from hash_forge import HashManager

manager = HashManager.from_algorithms("blake3")

# Binary API: no text encoding, memoryview accepted
digest = manager.hash_bytes(b"\x00\xff binary payload")
assert manager.verify_bytes(memoryview(b"\x00\xff binary payload"), digest)

# File streaming: constant bounded memory regardless of file size
with tempfile.NamedTemporaryFile(delete=False, dir=".") as handle:
    handle.write(os.urandom(5 * 1024 * 1024))
    path = handle.name
try:
    file_hash = manager.hash_file(path)
    assert manager.verify_file(path, file_hash)
    print(f"5 MiB file hash: {file_hash}")
finally:
    os.unlink(path)

# Parallel batch: one native call, GIL released, rayon pool
hashes = manager.hash_many([f"item-{i}" for i in range(1000)])
assert manager.verify_many([(f"item-{i}", h) for i, h in enumerate(hashes)]) == [True] * 1000
print(f"batch: {len(hashes)} hashes verified")
print("streaming_batch example OK")
