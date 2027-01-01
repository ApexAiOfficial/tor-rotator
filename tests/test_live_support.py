"""The live suite's repetition must forgive a silent provider and nothing else."""

from __future__ import annotations

import json

import pytest

from fakes import EXIT_A
from live_support import ATTEMPTS, repeat_while_unanswered
from tor_rotator.config import SocksConfig, VerifyConfig
from tor_rotator.errors import ProbeError
from tor_rotator.transport import HttpResponse
from tor_rotator.verify import ExitVerifier

NAMES = ("torproject", "ipify", "icanhazip")


class Network:
    """Made-up exits: each names the providers it cannot reach, and whether it is Tor."""

    def __init__(self, *exits: set[str], is_tor: bool = True) -> None:
        self.exits = list(exits)
        self.is_tor = is_tor
        self.steps = 0
        self.changes = 0

    def fetch(self, url: str) -> HttpResponse:
        if any(name in url for name in self.exits[0]):
            raise ProbeError("SSLEOFError: EOF occurred in violation of protocol")
        if "torproject" in url:
            return HttpResponse(200, "OK", json.dumps({"IsTor": self.is_tor, "IP": EXIT_A}).encode())
        body = json.dumps({"ip": EXIT_A}) if "ipify" in url else EXIT_A
        return HttpResponse(200, "OK", body.encode())

    def verify(self) -> dict[str, object]:
        self.steps += 1
        return ExitVerifier(SocksConfig(), VerifyConfig(), fetch=self.fetch).verify().to_dict()

    def change_exit(self) -> None:
        self.changes += 1
        if len(self.exits) > 1:
            self.exits.pop(0)

    def run(self, **options):
        return repeat_while_unanswered(self.verify, lambda v: v, change_exit=self.change_exit, **options)


def test_an_exit_that_drops_one_provider_is_left_for_another():
    network = Network({"torproject"}, set())
    assert network.run()["ok"]
    assert (network.steps, network.changes) == (2, 1)


def test_a_success_is_not_repeated():
    network = Network(set())
    assert network.run()["ok"]
    assert (network.steps, network.changes) == (1, 0)


def test_a_stricter_acceptance_repeats_a_success_with_a_missing_answer():
    network = Network({"icanhazip"}, set())
    result = network.run(accept=lambda v: v["ok"] and v["agreeing"] == 3)
    assert result["agreeing"] == 3
    assert network.steps == 2


def test_traffic_outside_tor_fails_at_once():
    network = Network(set(), is_tor=False)
    result = network.run()
    assert not result["ok"]
    assert result["tor_confirmed"] is False
    assert (network.steps, network.changes) == (1, 0)


def test_traffic_outside_tor_fails_at_once_even_with_a_silent_provider():
    network = Network({"ipify"}, set(), is_tor=False)
    assert not network.run()["ok"]
    assert network.steps == 1


@pytest.mark.parametrize("silent", [{"torproject"}, set(NAMES)])
def test_missing_tor_confirmation_fails_after_a_bounded_number_of_attempts(silent):
    network = Network(silent)
    assert not network.run()["ok"]
    assert (network.steps, network.changes) == (ATTEMPTS, ATTEMPTS - 1)
