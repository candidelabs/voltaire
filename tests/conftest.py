"""Shared fixtures for the unit tests in this directory."""
import pytest

import voltaire_bundler.gas.fee_history_tip as fee_history_tip


@pytest.fixture(autouse=True)
def no_fee_history_node(monkeypatch):
    """Every GasPriceCache carries an on-demand eth_feeHistory cache,
    and the userop fee check reads it. Without this a test that builds
    a real GasPriceCache would send that request to its placeholder
    node URL. Here the request fails at once, which the cache turns
    into "no sample": callers fall back to the node's quote, as they
    did before eth_feeHistory was used. Tests that want a sample
    replace this stub themselves."""
    async def unavailable(*_args, **_kwargs):
        raise ConnectionError("no eth node in unit tests")

    monkeypatch.setattr(fee_history_tip, "send_rpc_request_once", unavailable)
