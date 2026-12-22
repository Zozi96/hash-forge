"""Rotating pepper: old hashes keep verifying and rotate on login."""

from hash_forge import HashManager
from hash_forge.hashers import PBKDF2Sha256Hasher

password = "correct horse battery staple"

v1 = HashManager(PBKDF2Sha256Hasher(), pepper=b"pepper-v1-secret", pepper_id="v1")
stored = v1.hash(password)
print(f"stored with pepper v1: ...{stored[-12:]}")

# Rotate: new active pepper v2, v1 kept for verification only
v2 = HashManager(
    PBKDF2Sha256Hasher(),
    pepper=b"pepper-v2-secret",
    pepper_id="v2",
    previous_peppers={"v1": b"pepper-v1-secret"},
)
assert v2.verify(password, stored) is True
assert v2.needs_rehash(stored) is True
ok, rotated = v2.verify_and_update(password, stored)
assert ok and rotated is not None and rotated.endswith("$pepper:v2")
assert v2.verify(password, rotated) is True and v2.needs_rehash(rotated) is False
print("pepper rotated v1 -> v2 on login")
print("rotating_pepper example OK")
