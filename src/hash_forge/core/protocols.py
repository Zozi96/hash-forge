from abc import abstractmethod
from typing import ClassVar, Protocol


def get_algorithm_token(hashed_string: str) -> str | None:
    """Return the exact algorithm token from a dollar-delimited hash."""
    algorithm, separator, _ = hashed_string.partition("$")
    if not separator or not algorithm:
        return None
    return algorithm


class PHasher(Protocol):
    algorithm: ClassVar[str]

    def can_handle(self, hashed_string: str) -> bool:
        """
        Check if this hasher can handle the given hashed string.

        Args:
            hashed_string: The hashed string to check

        Returns:
            bool: True if this hasher can handle the hash, False otherwise
        """
        return get_algorithm_token(hashed_string) == self.algorithm

    @abstractmethod
    def hash(self, _string: str, /) -> str:
        """
        Computes the hash of the given string.

        Args:
            _string (str): The input string to be hashed.

        Returns:
            str: The resulting hash as a string.

        Raises:
            NotImplementedError: This method should be implemented by subclasses.
        """
        raise NotImplementedError

    @abstractmethod
    def verify(self, _string: str, _hashed_string: str, /) -> bool:
        """
        Verify if the provided string matches the hashed string.

        Args:
            _string (str): The original string to verify.
            _hashed_string (str): The hashed string to compare against.

        Returns:
            bool: True if the original string matches the hashed string, False otherwise.

        Raises:
            NotImplementedError: This method should be implemented by subclasses.
        """
        raise NotImplementedError

    @abstractmethod
    def needs_rehash(self, _hashed_string: str, /) -> bool:
        """
        Determine if a hashed string needs to be rehashed.

        Args:
            _hashed_string (str): The hashed string to check.

        Returns:
            bool: True if the hashed string needs to be rehashed, False otherwise.

        Raises:
            NotImplementedError: This method should be implemented by subclasses.
        """
        raise NotImplementedError
