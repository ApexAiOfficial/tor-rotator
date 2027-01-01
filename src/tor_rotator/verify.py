"""Independent exit verification: query providers through Tor, then apply consensus.

Probes run **sequentially** on purpose. They share one SOCKS isolation bucket, so the
first probe causes Tor to build (or select) a circuit and the rest normally reuse it.
Concurrent first requests right after ``NEWNYM`` can make Tor build several circuits at
once, which would produce exactly the disagreement that strict consensus rejects.

Sharing a bucket does not *pin* a circuit, though: Tor may move an individual stream to
another circuit (for instance when an exit refuses a destination), so providers can
legitimately disagree. Live testing showed this right after bootstrap. A disagreement-only
failure is therefore re-sampled with a fresh sequential round (``verify.max_rounds``); Tor
prefers the most recently used circuit, so the next round normally converges on one exit.

A provider that fails to answer is different from one that disagrees. Exits drop single
connections, and the default quorum depends on one particular provider: only
check.torproject.org can confirm Tor. When a round fails for missing answers alone, the
providers that failed are therefore asked again, at most ``PROVIDER_RETRIES`` times each per
verification. Nothing is asked again when no provider answered (Tor or the network is down).
Asking again is also bounded in time: a provider that timed out is not asked again, and no
verification lasts longer for it than it would if every provider timed out.
"""

from __future__ import annotations

import http.client
import logging
import ssl
import time
from collections.abc import Callable
from typing import Final

from . import consensus, providers
from .config import SocksConfig, VerifyConfig
from .errors import ConfigurationError, ProbeTimeoutError, TorRotatorError
from .models import ProviderObservation, VerificationResult
from .socks import SocksEndpoint
from .transport import HttpResponse, create_ssl_context, https_get

USER_AGENT = "tor-rotator"
"""Deliberately unversioned: a version string adds a fingerprinting bit and no value."""

PROVIDER_RETRIES: Final = 2
"""How often one verification asks a provider again after it failed to answer."""

LOG = logging.getLogger("tor_rotator")

Fetch = Callable[[str], HttpResponse]


class ExitVerifier:
    """Verify the current Tor exit with a multi-provider quorum."""

    def __init__(
        self,
        socks: SocksConfig,
        config: VerifyConfig,
        *,
        fetch: Fetch | None = None,
        clock: Callable[[], float] = time.monotonic,
        cancelled: Callable[[], bool] | None = None,
    ) -> None:
        self.socks = socks
        self.config = config
        self._providers = providers.resolve(config.providers, config.custom_providers)
        self._endpoint = SocksEndpoint.from_config(socks)
        self._fetch = fetch
        self._clock = clock
        self._cancelled = cancelled or (lambda: False)
        self._ssl_context: ssl.SSLContext | None = None
        if fetch is None:
            # Fail fast on a broken trust store instead of on the first rotation.
            try:
                self._ssl_context = create_ssl_context(config.ca_file)
            except (OSError, ValueError) as exc:
                raise ConfigurationError(f"cannot load TLS trust store: {exc}") from exc

    @property
    def provider_names(self) -> tuple[str, ...]:
        return tuple(p.name for p in self._providers)

    def verify(self) -> VerificationResult:
        """Verify the exit, re-sampling (up to ``max_rounds``) only when providers disagree.

        Within a round, providers that failed are asked again when the round needs them.

        Never raises for network or provider failures; those become observations.
        """
        fetch = self._fetch or self._default_fetch()
        started = self._clock()
        rounds = 0
        retries = [PROVIDER_RETRIES] * len(self._providers)
        # A lone provider gets room for one more probe.
        ask_until = started + max(2, len(self._providers)) * self.config.timeout_seconds
        while True:
            rounds += 1
            observations, outcome = self._round(fetch, retries, ask_until)
            if not outcome.resample or rounds >= self.config.max_rounds or self._cancelled():
                break
        return VerificationResult(
            ok=outcome.ok,
            ip=outcome.ip,
            tor_confirmed=outcome.tor_confirmed,
            quorum=self.config.quorum,
            agreeing=outcome.agreeing,
            dissenting=outcome.dissenting,
            responded=outcome.responded,
            candidate_ip=outcome.candidate_ip,
            observations=tuple(observations),
            duration_ms=_ms(self._clock() - started),
            error=outcome.error,
            rounds=rounds,
        )

    def _round(
        self, fetch: Fetch, retries: list[int], ask_until: float
    ) -> tuple[list[ProviderObservation], consensus.ConsensusOutcome]:
        """Ask every provider once, then the failed ones again while the outcome needs them.

        *retries* holds what is left of each provider's allowance and is updated in place.
        No provider is asked again when its probe could end after *ask_until*.
        """

        def room() -> bool:
            return self._clock() + self.config.timeout_seconds <= ask_until

        timed_out: set[str] = set()
        observations = [self._probe(p, fetch, timed_out) for p in self._providers]
        while True:
            outcome = consensus.evaluate(
                observations,
                quorum=self.config.quorum,
                require_unanimous=self.config.require_unanimous,
                require_tor_confirmation=self.config.require_tor_confirmation,
            )
            # One answer shows that Tor and the network work. A lone provider has no peer to
            # show that, so it is always asked again.
            reachable = outcome.responded > 0 or len(self._providers) == 1
            silent = [
                i
                for i, o in enumerate(observations)
                if not o.ok and retries[i] > 0 and o.provider not in timed_out
            ]
            if not (outcome.starved and reachable and silent and room()) or self._cancelled():
                return observations, outcome
            for index in silent:
                if not room():
                    break
                retries[index] -= 1
                provider = self._providers[index]
                LOG.info(
                    "verification provider failed to answer; asking again",
                    extra={"provider": provider.name, "error": observations[index].error},
                )
                observations[index] = self._probe(provider, fetch, timed_out)

    def _default_fetch(self) -> Fetch:
        context = self._ssl_context
        if context is None:  # pragma: no cover - set in __init__ whenever fetch is None
            raise ConfigurationError("TLS trust store was not loaded")

        def fetch(url: str) -> HttpResponse:
            return https_get(
                url,
                endpoint=self._endpoint,
                ssl_context=context,
                timeout=self.config.timeout_seconds,
                user_agent=USER_AGENT,
            )

        return fetch

    def _probe(self, provider: providers.Provider, fetch: Fetch, timed_out: set[str]) -> ProviderObservation:
        """Ask *provider* once; its name is added to *timed_out* if the deadline passed."""
        if self._cancelled():
            return ProviderObservation(provider=provider.name, ok=False, error="cancelled: stop requested")
        started = self._clock()
        try:
            response = fetch(provider.url)
            if response.status != 200:
                raise ValueError(f"HTTP {response.status} {response.reason}".strip())
            ip, is_tor = provider.parser(response.body)
            if not provider.tor_authority:
                is_tor = None  # only a Tor-authoritative provider may vouch for (or against) Tor
        except (TorRotatorError, OSError, http.client.HTTPException, ValueError) as exc:
            if isinstance(exc, ProbeTimeoutError):
                timed_out.add(provider.name)
            return ProviderObservation(
                provider=provider.name,
                ok=False,
                latency_ms=_ms(self._clock() - started),
                error=f"{type(exc).__name__}: {exc}",
            )
        return ProviderObservation(
            provider=provider.name,
            ok=True,
            ip=ip,
            is_tor=is_tor,
            latency_ms=_ms(self._clock() - started),
        )


ExitIpVerifier = ExitVerifier
"""Backwards-compatible alias for the 1.x class name."""


def _ms(seconds: float) -> int:
    return max(0, round(seconds * 1000))
