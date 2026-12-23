"""Type stubs for the native Rust extension `hash_forge._native`."""

from collections.abc import Sequence
from typing import Literal

def native_version() -> str: ...
def constant_time_eq(a: bytes, b: bytes) -> bool: ...
def digest_bytes(algorithm: str, data: bytes | bytearray) -> bytes: ...
def blake2b_digest(data: bytes | bytearray, key: bytes | bytearray, digest_size: int) -> bytes: ...
def hmac_sha256_hex(key: bytes | bytearray, data: bytes | bytearray) -> str: ...
def random_bytes(n: int) -> bytes: ...
def hash_file(algorithm: str, path: str, suffix: bytes) -> bytes: ...
def hash_file_blake2b(path: str, key: bytes, digest_size: int) -> bytes: ...
def hash_many_digest(algorithm: str, items: list[bytes | bytearray]) -> list[bytes]: ...
def hash_many_blake2b(items: list[bytes | bytearray], key: bytes, digest_size: int) -> list[bytes]: ...
def hash_many_salted_digest(
    algorithm: str, items: list[bytes | bytearray], salt_len: int
) -> list[tuple[str, bytes]]: ...
def verify_many_digest(
    algorithm: str, pairs: list[tuple[bytes | bytearray, bytes | bytearray]]
) -> list[bool]: ...
def verify_many_blake2b(
    pairs: list[tuple[bytes | bytearray, bytes | bytearray]], key: bytes, digest_size: int
) -> list[bool]: ...
def verify_many_salted_digest(
    algorithm: str, triples: list[tuple[bytes | bytearray, bytes | bytearray, bytes | bytearray]]
) -> list[bool]: ...
def argon2_hash(
    password: bytes, time_cost: int, memory_cost: int, parallelism: int, hash_len: int, salt_len: int
) -> str: ...
def argon2_verify(
    password: bytes,
    phc: str,
    max_memory_cost: int = 1_048_576,
    max_time_cost: int = 64,
    max_parallelism: int = 16,
) -> bool: ...
def argon2_needs_rehash(phc: str, time_cost: int, memory_cost: int, parallelism: int, hash_len: int) -> bool: ...
def bcrypt_hash(password: bytes, cost: int) -> str: ...
def bcrypt_verify(password: bytes, hashed: str) -> bool: ...
def bcrypt_sha256_hash(password: bytes, cost: int) -> str: ...
def bcrypt_sha256_verify(password: bytes, hashed: str) -> bool: ...
def scrypt_derive(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes: ...
def pbkdf2_derive(password: bytes, salt: bytes, iterations: int, algorithm: str, dklen: int) -> bytes: ...
def detect_interop_format(hashed: str) -> str | None: ...
def canonical_interop_algorithm(fmt: str, hashed: str) -> str: ...
def inspect_interop(hashed: str) -> dict[str, object] | None: ...
def parse_interop_pbkdf2(hashed: str) -> tuple[str, int, bytes, bytes] | None: ...
def verify_interop(
    password: bytes,
    hashed: str,
    max_argon2_memory_cost: int = 1_048_576,
    max_argon2_time_cost: int = 64,
    max_argon2_parallelism: int = 16,
) -> bool: ...
def parse_builtin_hash(hashed: str) -> dict[str, object] | None: ...
def scrypt_hash(
    password: bytes,
    work_factor: int,
    block_size: int,
    parallelism: int,
    dklen: int,
    salt_len: int,
) -> str: ...
def scrypt_verify(
    password: bytes,
    hashed: str,
    min_n: int,
    min_r: int,
    min_p: int,
    max_n: int,
    max_r: int,
    max_p: int,
    default_dklen: int,
) -> bool: ...
def scrypt_needs_rehash(
    hashed: str,
    work_factor: int,
    block_size: int,
    parallelism: int,
    min_n: int,
    min_r: int,
    min_p: int,
    max_n: int,
    max_r: int,
    max_p: int,
) -> bool: ...
def estimate_hash_memory_mb(hashed: str) -> float | None: ...


class NativePepperRing:
    def __init__(
        self,
        pepper_id: str = "1",
        pepper: bytes | None = None,
        previous_peppers: dict[str, bytes] | None = None,
    ) -> None: ...
    @property
    def has_pepper(self) -> bool: ...
    @property
    def pepper_id(self) -> str: ...
    @property
    def previous_pepper_ids(self) -> list[str]: ...
    @property
    def is_closed(self) -> bool: ...
    def apply_current(self, data: bytes | bytearray) -> str: ...
    def apply_for(self, pepper_id: str, data: bytes | bytearray) -> str | None: ...
    def apply_many_current(self, items: Sequence[bytes | bytearray]) -> list[str]: ...
    def pepper_and_argon2_hash(
        self,
        password: bytes,
        time_cost: int,
        memory_cost: int,
        parallelism: int,
        hash_len: int,
        salt_len: int,
    ) -> str: ...
    def pepper_and_bcrypt_hash(self, password: bytes, cost: int, sha256_prehash: bool) -> str: ...
    def pepper_and_scrypt_hash(
        self,
        password: bytes,
        work_factor: int,
        block_size: int,
        parallelism: int,
        dklen: int,
        salt_len: int,
    ) -> str: ...
    def pepper_and_pbkdf2_hash(
        self,
        password: bytes,
        iterations: int,
        algorithm: str,
        dklen: int,
        salt_len: int,
    ) -> str: ...
    def close(self) -> None: ...
    def pepper_bytes(self) -> bytes | None: ...
    def previous_peppers_bytes(self) -> dict[str, bytes]: ...


class NativeBlake2Key:
    def __init__(self, key: bytes) -> None: ...
    @property
    def is_closed(self) -> bool: ...
    def digest(self, data: bytes | bytearray, digest_size: int) -> bytes: ...
    def hash_file(self, path: str, digest_size: int) -> bytes: ...
    def hash_many(self, items: Sequence[bytes | bytearray], digest_size: int) -> list[bytes]: ...
    def verify_many(
        self, pairs: Sequence[tuple[bytes | bytearray, bytes | bytearray]], digest_size: int
    ) -> list[bool]: ...
    def close(self) -> None: ...
    def key_bytes(self) -> bytes: ...


class NativeBudgetPermit:
    @property
    def estimated_mb(self) -> float: ...
    @property
    def is_released(self) -> bool: ...
    def release(self) -> None: ...
    def __enter__(self) -> NativeBudgetPermit: ...
    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: object,
    ) -> Literal[False]: ...


class NativeResourceLimiter:
    def __init__(
        self,
        max_concurrency: int | None = None,
        max_memory_mb: float | None = None,
    ) -> None: ...
    @property
    def max_concurrency(self) -> int | None: ...
    @property
    def max_memory_mb(self) -> float | None: ...
    @property
    def memory_used_mb(self) -> float: ...
    @property
    def active_count(self) -> int: ...
    def try_acquire(self, est_mb: float) -> NativeBudgetPermit | None: ...
    def acquire_blocking(self, est_mb: float, timeout: float | None = None) -> NativeBudgetPermit: ...
    def register_listener(self, callback: object) -> int: ...
    def unregister_listener(self, listener_id: int) -> None: ...
    def clear_listeners(self) -> None: ...


def hash_many_argon2(
    items: Sequence[bytes | bytearray],
    time_cost: int,
    memory_cost: int,
    parallelism: int,
    hash_len: int,
    salt_len: int,
    limiter: NativeResourceLimiter | None = None,
    timeout: float | None = None,
    pepper_ring: NativePepperRing | None = None,
) -> list[str]: ...
def verify_many_argon2(
    pairs: Sequence[tuple[bytes | bytearray, str]],
    max_memory_cost: int = 1_048_576,
    max_time_cost: int = 64,
    max_parallelism: int = 16,
    limiter: NativeResourceLimiter | None = None,
    timeout: float | None = None,
    pepper_ring: NativePepperRing | None = None,
) -> list[bool]: ...
def hash_many_bcrypt(
    items: Sequence[bytes | bytearray],
    cost: int,
    sha256_prehash: bool = False,
    limiter: NativeResourceLimiter | None = None,
    timeout: float | None = None,
    pepper_ring: NativePepperRing | None = None,
) -> list[str]: ...
def verify_many_bcrypt(
    pairs: Sequence[tuple[bytes | bytearray, str]],
    sha256_prehash: bool = False,
    limiter: NativeResourceLimiter | None = None,
    timeout: float | None = None,
    pepper_ring: NativePepperRing | None = None,
) -> list[bool]: ...
def hash_many_scrypt(
    items: Sequence[bytes | bytearray],
    work_factor: int,
    block_size: int,
    parallelism: int,
    dklen: int,
    salt_len: int,
    limiter: NativeResourceLimiter | None = None,
    timeout: float | None = None,
    pepper_ring: NativePepperRing | None = None,
) -> list[str]: ...
def verify_many_scrypt(
    pairs: Sequence[tuple[bytes | bytearray, str]],
    min_n: int,
    min_r: int,
    min_p: int,
    max_n: int,
    max_r: int,
    max_p: int,
    default_dklen: int,
    limiter: NativeResourceLimiter | None = None,
    timeout: float | None = None,
    pepper_ring: NativePepperRing | None = None,
) -> list[bool]: ...
def hash_many_pbkdf2(
    items: Sequence[bytes | bytearray],
    iterations: int,
    algorithm: str,
    dklen: int,
    salt_len: int,
    limiter: NativeResourceLimiter | None = None,
    timeout: float | None = None,
    pepper_ring: NativePepperRing | None = None,
) -> list[str]: ...
def verify_many_pbkdf2(
    pairs: Sequence[tuple[bytes | bytearray, str]],
    algorithm: str,
    dklen: int,
    limiter: NativeResourceLimiter | None = None,
    timeout: float | None = None,
    pepper_ring: NativePepperRing | None = None,
) -> list[bool]: ...
