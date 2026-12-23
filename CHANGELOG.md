# Changelog

All notable changes to Hash Forge will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [5.0.1] - 2026-12-23

### Fixed
- Replaced relative image and repository links in `README.md` (`docs/assets/logo.svg`, `examples/`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE`) with absolute HTTPS URLs so the logo and links render properly on PyPI as well as GitHub.

## [5.0.0] - 2026-12-23

### Breaking Changes
- Removed empty no-op extras (`bcrypt`, `argon2`, `crypto`, `blake3`) from `pyproject.toml`; only `docs` remains.
- Removed `NATIVE_AVAILABLE` and `native_available()` from `hash_forge.native` (the native extension `hash_forge._native` is unconditionally required).
- Removed deprecated loader/attribute APIs: `EXTRA_BY_MODULE`, `PHasher.library_module`, `PHasher.load_library()`, and `PBKDF2Sha*Hasher.digest`.
- Removed deprecated `WhirlpoolHasher` (SHA-512 legacy) and legacy factory/policy aliases (`"blake2b"`, `"RIPEMD-160"`). Existing stored `blake2b$...` and `RIPEMD-160$...` hashes still verify via `Blake2Hasher` / `Ripemd160Hasher` and flag `needs_rehash() == True`.
- Strictly encapsulated secrets inside Rust `Zeroizing<Vec<u8>>` containers: removed `HashManager.pepper`, `HashManager.previous_peppers`, `HashManager._pepper_for`, `NativePepperRing.pepper_bytes()`, `NativePepperRing.previous_peppers_bytes()`, `Blake2Hasher.key` (getter/setter), and `NativeBlake2Key.key_bytes()`. Use metadata-only properties (`has_pepper`, `pepper_id`, `previous_pepper_ids`, `Blake2Hasher.has_key`, `Blake2Hasher.key_len`) and `Blake2Hasher.rotate_key()`. See `docs/migration-v4-to-v5.md`.

### Added
- Pure-Rust domain layer (`rust/src/domain/`, zero `pyo3` imports) with `CoreError`, native wire-format parsing/validation, and zero-regex PHC/Passlib/Django interop (`base64ct`).
- Atomic `bcrypt_sha256` and HMAC-SHA256 peppering in Rust, PBKDF2-SHA512 interop in Rust, `cargo-deny` supply-chain enforcement in CI, and CSPRNG/constant-time unification on `hash_forge._native` (keeping `PasswordHashPolicy.fips()` on OS OpenSSL `hashlib.pbkdf2_hmac`).
- `Zeroizing<Vec<u8>>` secret containers (`PepperRing`, `Blake2Key`) with deterministic `Drop`/`.close()` and fail-closed hashing after closing a peppered `HashManager`.
- Unified Rust `ResourceLimiter` (`max_concurrency`, `max_memory_mb`, `acquire_timeout`) shared across sync multi-threaded callers, `asyncio` tasks (non-blocking wakeups outside the Rust mutex), and multiple event loops.
- `ResourceLimiter`-bounded parallel `rayon` KDF batching (`hash_many`/`verify_many`) for all six built-in password KDFs with cooperative cancellation and rotating pepper support (FIPS PBKDF2 stays strictly sequential on `hashlib.pbkdf2_hmac`).
- Updated benchmarks (`benchmarks/README.md`) and v4 → v5 migration guide (`docs/migration-v4-to-v5.md`), recording the decision to retain the single Rust crate (`rust/src/domain/` + `rust/src/py/`).

## [4.0.0] - 2026-12-22

### Added
- Native Rust core (`hash_forge._native`, PyO3 + maturin, abi3-py311) replacing all external Python dependencies: **zero external runtime dependencies** — every algorithm works with a plain `pip install hash-forge`.
- Binary/streaming/batch APIs: `hash_bytes`/`verify_bytes`, `hash_file`/`verify_file` (chunked + mmap, rayon-parallel BLAKE3), `hash_many`/`verify_many`.
- Bounded async concurrency pool with memory budget and backpressure (`max_concurrency`, `max_memory_mb`, `acquire_timeout`).
- Production auth features: PHC/Passlib/Django format interop with `verify_and_update()` migration, `verify_or_dummy()`/`verify_or_dummy_async()`, rotating peppers (`pepper`, `pepper_id`, `previous_peppers`), multi-algorithm `PasswordHashPolicy.calibrate()`, and complete `inspect()` parameters for Argon2/Scrypt.
- Benchmark suite (`benchmarks/`) and a v3 → v4 migration guide (`docs/migration-v3-to-v4.md`).

### Changed
- All hashers (BLAKE3, BLAKE2b, SHA-3, RIPEMD-160, Whirlpool, Argon2id, BCrypt, BCrypt-SHA256, Scrypt, PBKDF2) now run on audited Rust crates (RustCrypto, official `blake3`, `argon2`, `bcrypt`, `scrypt`, `pbkdf2`) with `subtle` constant-time comparison and `zeroize`d secret buffers. Wire formats are 100% backward compatible with v3.x (bidirectional test vectors).
- Extras `argon2`, `bcrypt`, `crypto`, `blake3` are now empty no-ops so existing installs keep working.
- `PasswordHashPolicy.fips()` explicitly selects the `hashlib` (OS OpenSSL) PBKDF2 backend.
- Wheels are now built per platform with maturin-action (manylinux/musllinux x86_64+aarch64, macOS x86_64/arm64, Windows x64/arm64) plus sdist; CI runs `cargo fmt`, `cargo clippy -D warnings`, `cargo test` and `cargo audit` on every PR.


## [3.2.1] - 2026-12-22

### Added
- Support for Python 3.15 (verified on CPython 3.15.3): CI matrix, package classifiers, and lint/publish workflows now include 3.15.

### Changed
- Updated all pinned optional dependencies to their latest releases, each verified with the full test suite (160 tests) on Python 3.11, 3.14 and 3.15, plus a clean-venv install check of every algorithm:
  - `blake3` 1.0.7 → 1.0.12 — required for Python 3.15: 1.0.7 ships no CPython 3.15 wheel and its source build fails on 3.15 (PyO3 0.26 supports Python up to 3.14); 1.0.11+ ships cp315 wheels.
  - `bcrypt` 5.0.0 → 5.1.0.
  - `pycryptodome` 3.23.0 → 4.8.0 — major version, but hash-forge only uses `Crypto.Hash.RIPEMD160` and `Crypto.Hash.SHA512`; both verified working on 4.8.0.
  - `argon2-cffi` stays at 25.1.0 (latest); its `argon2-cffi-bindings` transitive dependency moves 25.1.0 → 26.2.0 via the lockfile.
- Refreshed the development lockfile (`uv lock --upgrade`): mypy 2.5.0, pytest 9.2.0, pytest-asyncio 1.5.0, ruff 0.17.8, coverage 7.18.0. Ruff and mypy strict stay clean.


## [3.2.0] - 2026-06-05

### Added
- `PasswordHashPolicy` profiles for recommended, FIPS, legacy compatibility, and calibrated password hashing.
- `HashManager.from_policy()` and `verify_and_update()` for safer password migration flows.
- Algorithm classification helpers: `classify_algorithm()` and `canonical_algorithm()`.

### Fixed
- Exact algorithm dispatch now prevents `bcrypt_sha256` hashes from routing to plain `bcrypt`.
- `HashManager.list_algorithms()` and `repr()` now preserve insertion order.
- PBKDF2 and SHA-3 parsers now reject non-canonical hashes with trailing fields.
- Scrypt now validates constructor and stored-hash parameters and rejects costs outside verification bounds.
- `HashForgeConfig.get_hasher_config("scrypt")` now passes the correct constructor keywords.
- Public identifiers now support canonical `blake2` and `ripemd160`, with legacy aliases retained.
- `WhirlpoolHasher` is deprecated and blocks new hashing unless explicitly enabled for legacy compatibility.
- Version metadata is synchronized at `3.2.0`.

### Changed
- Enforced documented minimums for PBKDF2, BCrypt, Argon2, and Scrypt.
- CI now runs lint, mypy, tests, coverage, build, and wheel smoke install checks.

## [3.0.1] - 2024-10-03

### Added
- **Examples directory** with practical usage examples:
  - `basic_usage.py` - Fundamental operations and common patterns
  - `async_fastapi.py` - FastAPI integration with async support
  - `builder_pattern.py` - Fluent builder API examples
- **Documentation files** for better developer experience:
  - `CHANGELOG.md` - Version history and changes
  - `SECURITY.md` - Security best practices and vulnerability reporting
  - `CONTRIBUTING.md` - Contribution guidelines

### Fixed
- Fixed version synchronization between `pyproject.toml` and `__init__.py`
- Improved type hints for better IDE support:
  - Changed `HasherFactory.list_algorithms()` return type to `Sequence[AlgorithmType]` for better type variance
  - Added `TYPE_CHECKING` stubs to `AsyncHashMixin` to prevent false positive type errors
  - Fixed test type narrowing with `isinstance()` checks

### Changed
- Updated internal type annotations for cleaner Pylance/Pyright compatibility

## [3.0.0] - 2024-10-03

### Breaking Changes
- **Reorganized internal module structure** into logical directories:
  - `core/` - Core functionality (manager, builder, factory, protocols, base_hasher)
  - `config/` - Configuration and settings (config_loader, logging, constants)
  - `utils/` - Utility functions
  - `hashers/` - Algorithm implementations
- **Internal imports changed** (e.g., `hash_forge.protocols` → `hash_forge.core.protocols`)
- **Public API remains backward compatible** - no changes needed for most users

### Added
- **Full Async/Await Support** with `AsyncHashMixin`
  - `hash_async()` - Non-blocking hashing with thread pool executor
  - `verify_async()` - Non-blocking password verification
  - `needs_rehash_async()` - Async rehash checking
  - `hash_many_async()` - Concurrent batch hashing (3-5x faster)
  - `verify_many_async()` - Concurrent batch verification
- **Builder Pattern** with fluent API via `HashManagerBuilder`
  - `.with_algorithm(name, **params)` - Add algorithm by name with custom params
  - `.with_hasher(instance)` - Add pre-configured hasher instance
  - `.with_preferred(algorithm)` - Set preferred algorithm explicitly
  - `.build()` - Create HashManager instance
- **Configuration Management** with `HashForgeConfig`
  - `.from_env(prefix)` - Load from environment variables
  - `.from_json(path)` - Load from JSON files
  - `.from_dict(data)` - Load from dictionary
  - `.to_json(path)` - Export configuration to JSON
  - `.get_hasher_config(algorithm)` - Get algorithm-specific params
- **Logging Infrastructure** for debugging and monitoring
  - `get_logger(name)` - Get namespaced logger
  - `configure_logging(level)` - Set global log level
  - Structured logging across all hashers
- **Chain of Responsibility Pattern**
  - Each hasher can autonomously determine via `can_handle()` if it can process a hash
  - More robust algorithm detection
- **Template Method Pattern** in `BaseHasher`
  - Reduced code duplication by 40% across all hashers
  - Centralized error handling and logging
  - Abstract methods: `_do_hash()`, `_parse_hash()`, `_do_verify()`, `_check_needs_rehash()`
- **Auto-Discovery Pattern** for hasher registration
  - Automatic registration via class attributes
  - No manual factory registration needed

### Changed
- **Performance Improvements**:
  - O(1) hasher lookup with internal mapping (vs O(n) iteration)
  - Async batch operations: 3-5x faster for 10 hashes, 8-10x for 100 hashes
  - Thread pool executor for non-blocking operations in async contexts
  - Optimized memory usage with reduced object creation overhead
- Updated dependency versions:
  - `bcrypt==5.0.0` (was 4.2.1)
  - `argon2-cffi==25.1.0` (was 23.1.0)
  - `pycryptodome==3.23.0` (was 3.21.0)
  - `blake3==1.0.7` (was 1.0.4)
- Migrated from `tool.uv.dev-dependencies` to `dependency-groups.dev` in pyproject.toml
- Added `pytest-asyncio>=1.2.0` for async test support

### Performance Benchmarks
- 10 concurrent hashes: ~3-5x faster than sequential
- 100 concurrent hashes: ~8-10x faster than sequential
- 40% less code duplication = smaller memory footprint
- Non-blocking operations prevent event loop blocking in async contexts

### Documentation
- Added comprehensive async/await examples in README
- Added FastAPI integration example
- Added performance comparison examples
- Added migration guide from v2.x
- Added new project structure documentation
- Updated "What's New" section with v3.0.0 features

## [2.1.0] - 2024-08-30

### Added
- **Factory Pattern** with `HasherFactory`
  - `HasherFactory.create(algorithm, **kwargs)` - Create hashers by algorithm name
  - `HasherFactory.list_algorithms()` - List available algorithms
- **Type Safety** with `AlgorithmType` literal type
  - IDE autocomplete for algorithm names
  - Type checking for algorithm parameters
- **Convenience Methods**:
  - `HashManager.from_algorithms(*algorithms, **kwargs)` - Create manager from algorithm names
  - `HashManager.quick_hash(string, algorithm, **kwargs)` - One-liner hashing
- **Performance Optimization**:
  - O(1) hasher lookup with internal `hasher_map` dictionary
  - Optimized memory usage with reduced object creation

### Changed
- Enhanced test suite to 81+ tests
- Improved error messages and validation
- Better parameter validation across all hashers

### Fixed
- BCrypt hash parsing bug (rounds extraction from correct position)
- PBKDF2 minimum iteration validation (enforces 150K minimum)

## [2.0.0] - 2024-08-15

### Added
- **Blake3 Support** - Latest Blake variant with high performance and security
- Support for Python 3.13

### Changed
- Updated dependency versions for compatibility
- Improved CI/CD workflows for multi-version testing

## [1.2.2] - 2024-07-20

### Added
- Whirlpool hashing algorithm (512-bit hash)
- RIPEMD-160 hashing algorithm (160-bit hash)

### Changed
- Reorganized hasher imports for better structure
- Updated README with new algorithms and usage

### Fixed
- Ruff linting issues in CI pipeline
- Improved code formatting consistency

## [1.2.0] - 2024-06-15

### Added
- Blake2 hashing support with optional key parameter
- Scrypt hashing algorithm (memory-hard function)

### Changed
- Improved parameter validation across all hashers
- Enhanced documentation with more examples
- Better error messages for invalid inputs

## [1.1.0] - 2024-05-10

### Added
- Argon2 hashing algorithm support (memory-hard, recommended for passwords)
- BCrypt-SHA256 variant (BCrypt with SHA256 pre-hashing)
- `needs_rehash()` method to detect outdated hashes

### Changed
- Improved salt generation for PBKDF2
- Better error handling and validation
- Enhanced test coverage

## [1.0.0] - 2024-04-01

### Added
- Initial release of Hash Forge
- PBKDF2-SHA256 hashing (primary algorithm)
- PBKDF2-SHA1 hashing (legacy support)
- BCrypt hashing support
- `HashManager` for managing multiple algorithms
- Core methods: `hash()`, `verify()`
- Automatic algorithm detection from hash prefix
- Comprehensive test suite
- MIT License
- PyPI package publication

[4.0.0]: https://github.com/Zozi96/hash-forge/compare/v3.2.1...v4.0.0
[3.2.1]: https://github.com/Zozi96/hash-forge/compare/v3.2.0...v3.2.1
[3.2.0]: https://github.com/Zozi96/hash-forge/compare/v3.0.1...v3.2.0
[3.0.1]: https://github.com/Zozi96/hash-forge/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/Zozi96/hash-forge/compare/v2.1.0...v3.0.0
[2.1.0]: https://github.com/Zozi96/hash-forge/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/Zozi96/hash-forge/compare/v1.2.2...v2.0.0
[1.2.2]: https://github.com/Zozi96/hash-forge/compare/v1.2.0...v1.2.2
[1.2.0]: https://github.com/Zozi96/hash-forge/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/Zozi96/hash-forge/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Zozi96/hash-forge/releases/tag/v1.0.0
