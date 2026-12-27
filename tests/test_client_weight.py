"""Client aggregation weights: what the server accepts as num_examples.

No proof covers num_examples, so these checks are all the server has. The
attack cases (a weight that aborts the ElGamal round, a zero weight, a non-
integer) were each accepted or ended the server before the checks existed.
"""

import numpy as np
import pytest

from ppflx.core import client_weight as cw
from ppflx.core.elgamal_gnark import WEIGHT_LIMIT


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv(cw.WEIGHTS_ENV, raising=False)
    monkeypatch.delenv(cw.CAP_ENV, raising=False)


@pytest.mark.parametrize("value", [0, -1, 1.5, 10.0, "10", None, True, False])
def test_non_integer_or_non_positive_weight_is_rejected(value):
    assert cw.weight_rejection(value, None)


@pytest.mark.parametrize("value", [1, 7, np.int64(12), np.int32(3), 10**9])
def test_positive_integer_weight_is_accepted_without_a_cap(value):
    assert cw.weight_rejection(value, None) is None


def test_weight_above_the_cap_is_rejected():
    assert cw.weight_rejection(101, 100)
    assert cw.weight_rejection(100, 100) is None


def test_elgamal_cap_is_an_equal_share_of_the_circuit_limit():
    assert cw.round_cap(2, WEIGHT_LIMIT) == (WEIGHT_LIMIT - 1) // 2
    # Whichever clients are admitted, their weights sum below the limit.
    for k in (1, 2, 3, 7, 100):
        assert k * cw.round_cap(k, WEIGHT_LIMIT) < WEIGHT_LIMIT
    assert cw.round_cap(5) is None  # no circuit limit, no server cap


def test_server_cap_applies_and_never_raises_the_elgamal_share(monkeypatch):
    monkeypatch.setenv(cw.CAP_ENV, "50")
    assert cw.round_cap(2) == 50
    assert cw.round_cap(2, WEIGHT_LIMIT) == 50
    monkeypatch.setenv(cw.CAP_ENV, str(WEIGHT_LIMIT))
    assert cw.round_cap(4, WEIGHT_LIMIT) == (WEIGHT_LIMIT - 1) // 4


def test_equal_weights_ignore_the_reported_count(monkeypatch):
    monkeypatch.setenv(cw.WEIGHTS_ENV, "equal")
    assert cw.aggregation_weight(5000) == 1
    assert cw.round_cap(2, WEIGHT_LIMIT) is None  # the reported count no longer moves the aggregate
    monkeypatch.setenv(cw.WEIGHTS_ENV, "reported")
    assert cw.aggregation_weight(5000) == 5000


@pytest.mark.parametrize(("var", "value"), [(cw.WEIGHTS_ENV, "rows"), (cw.CAP_ENV, "0"), (cw.CAP_ENV, "-5"), (cw.CAP_ENV, "1e3")])
def test_malformed_setting_fails_at_server_start(monkeypatch, var, value):
    monkeypatch.setenv(var, value)
    with pytest.raises(ValueError, match=var):
        cw.check_weight_policy()
