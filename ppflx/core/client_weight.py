"""Client aggregation weights.

FedAvg weights each admitted client by the ``num_examples`` it reports. No proof
covers that number, so the server only checks it: an integer in ``[1, cap]``,
or the client is rejected. A client can still claim any weight up to the cap,
and with it a matching share of the round; set ``FL_CLIENT_WEIGHTS=equal`` to
weight every admitted client alike instead.

``FL_MAX_CLIENT_EXAMPLES`` (optional) is the server's cap. The ElGamal modes
also cap each client at ``(2^14 - 1) // k`` for a round with k uploads, so no
admitted set can exceed the circuit's aggregate weight and abort the round.
"""

from __future__ import annotations

import numbers
import os
from typing import Optional

WEIGHTS_ENV = "FL_CLIENT_WEIGHTS"
CAP_ENV = "FL_MAX_CLIENT_EXAMPLES"
POLICIES = ("reported", "equal")


def weights_policy() -> str:
    """``reported`` (default): each client's num_examples. ``equal``: weight 1 each."""
    value = os.environ.get(WEIGHTS_ENV, "") or "reported"
    if value not in POLICIES:
        raise ValueError(f"{WEIGHTS_ENV}={value!r}: want one of {', '.join(POLICIES)}")
    return value


def max_client_examples() -> Optional[int]:
    """The server's cap on a client's reported num_examples, or None for no cap."""
    raw = os.environ.get(CAP_ENV, "")
    if raw == "":
        return None
    if not raw.isdigit() or int(raw) < 1:
        raise ValueError(f"{CAP_ENV}={raw!r}: want a positive integer")
    return int(raw)


def check_weight_policy() -> None:
    """Fail at server start, not mid-round, on a malformed setting."""
    weights_policy()
    max_client_examples()


def round_cap(n_uploads: int, weight_limit: Optional[int] = None) -> Optional[int]:
    """The cap for one round. With a circuit weight limit and reported weights, no
    client may take more than an equal share of it, whichever clients are admitted."""
    cap = max_client_examples()
    if weight_limit is not None and weights_policy() == "reported":
        share = (weight_limit - 1) // max(1, n_uploads)
        cap = share if cap is None else min(cap, share)
    return cap


def weight_rejection(num_examples, cap: Optional[int]) -> Optional[str]:
    """Why a reported num_examples is refused, or None."""
    if isinstance(num_examples, bool) or not isinstance(num_examples, numbers.Integral):
        return f"num_examples {num_examples!r} is not an integer"
    if num_examples < 1:
        return f"num_examples {num_examples} must be at least 1"
    if cap is not None and num_examples > cap:
        return f"num_examples {num_examples} is above the server's cap of {cap}"
    return None


def aggregation_weight(num_examples) -> int:
    """The weight FedAvg gives a client that passed ``weight_rejection``."""
    return 1 if weights_policy() == "equal" else int(num_examples)
