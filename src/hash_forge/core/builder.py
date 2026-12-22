"""Builder pattern for HashManager configuration."""
from typing import Any

from hash_forge.core.factory import HasherFactory
from hash_forge.core.protocols import PHasher
from hash_forge.types import AlgorithmType


class HashManagerBuilder:
    """Builder for creating HashManager instances with fluent API.

    Example:
        hash_manager = (
            HashManagerBuilder()
            .with_algorithm("argon2", time_cost=4)
            .with_algorithm("bcrypt", rounds=14)
            .with_preferred("argon2")
            .build()
        )
    """

    def __init__(self) -> None:
        """Initialize the builder."""
        self._hashers: list[tuple[str, PHasher]] = []
        self._preferred_algorithm: str | None = None
        self._max_concurrency: int | None = None
        self._max_memory_mb: int | None = None
        self._acquire_timeout: float | None = None
        self._pepper: bytes | str | None = None
        self._pepper_id: str = "1"
        self._previous_peppers: dict[str, bytes | str] | None = None

    def with_algorithm(self, algorithm: AlgorithmType, **kwargs: Any) -> "HashManagerBuilder":
        """Add an algorithm with optional configuration."""
        hasher = HasherFactory.create(algorithm, **kwargs)
        self._hashers.append((algorithm, hasher))
        return self

    def with_hasher(self, hasher: PHasher) -> "HashManagerBuilder":
        """Add a pre-configured hasher instance."""
        self._hashers.append((hasher.algorithm, hasher))
        return self

    def with_preferred(self, algorithm: AlgorithmType) -> "HashManagerBuilder":
        """Set the preferred algorithm for hashing."""
        self._preferred_algorithm = algorithm
        return self

    def with_pool(
        self,
        max_concurrency: int | None = None,
        max_memory_mb: int | None = None,
        acquire_timeout: float | None = None,
    ) -> "HashManagerBuilder":
        """Configure bounded async pool limits on the built HashManager."""
        self._max_concurrency = max_concurrency
        self._max_memory_mb = max_memory_mb
        self._acquire_timeout = acquire_timeout
        return self

    def with_pepper(
        self,
        pepper: bytes | str,
        pepper_id: str = "1",
        previous_peppers: dict[str, bytes | str] | None = None,
    ) -> "HashManagerBuilder":
        """Configure rotating application-level pepper on the built HashManager."""
        self._pepper = pepper
        self._pepper_id = pepper_id
        self._previous_peppers = previous_peppers
        return self

    def build(self) -> Any:
        """Build the HashManager instance."""
        from hash_forge.core.manager import HashManager

        if not self._hashers:
            raise ValueError("At least one hasher must be added to the builder")

        hashers_dict = dict(self._hashers)

        if self._preferred_algorithm:
            if self._preferred_algorithm not in hashers_dict:
                raise ValueError(f"Preferred algorithm '{self._preferred_algorithm}' was not added to the builder")

            ordered_hashers = [hashers_dict[self._preferred_algorithm]]
            ordered_hashers.extend([h for alg, h in hashers_dict.items() if alg != self._preferred_algorithm])
        else:
            ordered_hashers = [h for _, h in self._hashers]

        return HashManager(
            *ordered_hashers,
            max_concurrency=self._max_concurrency,
            max_memory_mb=self._max_memory_mb,
            acquire_timeout=self._acquire_timeout,
            pepper=self._pepper,
            pepper_id=self._pepper_id,
            previous_peppers=self._previous_peppers,
        )
