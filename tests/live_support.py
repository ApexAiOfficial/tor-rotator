"""Bounded repetition for the live tests, separate so that it is tested offline.

The Tor network is not under test: an exit can keep resetting connections to one provider, and
then no client can verify that exit. Such a step is repeated through another exit. Everything
else is a result and is returned at once, above all a Tor-negative answer, so a SOCKS endpoint
that does not lead through Tor still fails the suite.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, TypeVar

T = TypeVar("T")
Verification = Mapping[str, Any]
"""A serialised ``VerificationResult``."""

ATTEMPTS = 3


def is_verified(verification: Verification) -> bool:
    return verification["ok"] is True


def lacks_an_answer(verification: Verification) -> bool:
    """A provider did not answer, and none of the answers denied Tor."""
    unanswered = any(not o["ok"] for o in verification["observations"])
    return unanswered and verification["tor_confirmed"] is not False


def repeat_while_unanswered(
    step: Callable[[], T],
    verification_of: Callable[[T], Verification],
    *,
    change_exit: Callable[[], object],
    accept: Callable[[Verification], bool] = is_verified,
    attempts: int = ATTEMPTS,
) -> T:
    """Run *step* until it is accepted, at most *attempts* times; return its last result.

    A step is repeated only when a provider did not answer it.
    """
    for _ in range(attempts - 1):
        result = step()
        verification = verification_of(result)
        if accept(verification) or not lacks_an_answer(verification):
            return result
        change_exit()
    return step()
