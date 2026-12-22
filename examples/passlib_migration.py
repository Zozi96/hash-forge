"""Migrate Passlib/Django/PHC hashes to hash-forge with verify_and_update."""

from hash_forge import HashManager

manager = HashManager.from_algorithms("argon2", "pbkdf2_sha256")

foreign_hashes = {
    # PHC string (e.g. produced by argon2-cffi / passlib)
    "phc_argon2id": "$argon2id$v=19$m=65536,t=3,p=1$/jQlZl1gnEfqQgKFOEPF9Q$0oHI4VpCVRxtzFcWdrYlZlfrwO9OtZqAtsAidyzjk74",
    # Passlib/crypt bcrypt
    "passlib_bcrypt": "$2b$12$4rBYz6dlEYayGu8oPlzUS.ezQHju3lH6ipsqeIY3R7pUlsl5gBjcG",
    # Django pbkdf2_sha256 (base64 hash, plain salt)
    "django_pbkdf2_sha256": "pbkdf2_sha256$600000$seasalt123456$42R0q1F+MWrR9IXMZCiI4MLhqGPdszjjHtGum2SKIq0=",
}

password = "correct horse battery staple"
for name, foreign in foreign_hashes.items():
    ok, new_hash = manager.verify_and_update(password, foreign)
    assert ok and new_hash is not None and new_hash.startswith("argon2$")
    print(f"{name}: verified and migrated -> {new_hash[:40]}...")

# Timing-safe login path: unknown users still cost a full verification
assert manager.verify_or_dummy(password, None) is False
print("passlib_migration example OK")
