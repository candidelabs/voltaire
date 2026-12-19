"""eth_feeHistory tip: parsing, the on-demand cache, and its use in
voltaire_feesPerGas.

The bundle sender's use of it (switching a pending bundle tx to this
tip) is covered in test_bundle_replacement_fees.py.
"""
from __future__ import annotations

import math
from types import SimpleNamespace

import pytest

import voltaire_bundler.execution_endpoint as ee
import voltaire_bundler.gas.fee_history_tip as fht
from voltaire_bundler.execution_endpoint import ExecutionEndpoint
from voltaire_bundler.gas.fee_history_tip import (
    FeeHistoryTipCache,
    parse_fee_history,
)


def fee_history(tips: list[int], ratios: list[float] | None = None,
                oldest: int = 100, low_tips: list[int] | None = None) -> dict:
    """An eth_feeHistory result. ``tips`` are the 50th-percentile tips
    per block, ``low_tips`` the 25th (default: a tenth of ``tips``)."""
    if low_tips is None:
        low_tips = [tip // 10 for tip in tips]
    return {
        "oldestBlock": hex(oldest),
        "baseFeePerGas": ["0x1"] * (len(tips) + 1),
        "gasUsedRatio": ratios if ratios is not None else [0.5] * len(tips),
        "reward": [[hex(low), hex(tip)] for low, tip in zip(low_tips, tips)],
    }


def test_tip_is_the_median_across_blocks():
    # One block of near-zero tips and one spike do not set the value.
    low, tip, latest = parse_fee_history(fee_history(
        [7, 1000, 1200, 900, 10**12], low_tips=[1, 50, 60, 40, 10**9]))
    assert tip == 1000
    assert low == 50
    assert latest == 104


def test_empty_blocks_are_left_out_of_the_median():
    low, tip, latest = parse_fee_history(
        fee_history([0, 0, 0, 800, 1000], [0, 0, 0, 0.4, 0.9]))
    assert (low, tip) == (80, 800)
    assert latest == 104


def test_all_blocks_empty_gives_no_tip():
    # Not zero: empty blocks say nothing about what a tx has to pay.
    assert parse_fee_history(fee_history([0, 0], [0, 0])) == (None, None, 101)


@pytest.mark.parametrize("bad", [
    None,
    {},
    {"oldestBlock": "0x1", "gasUsedRatio": [0.5]},              # no reward
    {"oldestBlock": "0x1", "gasUsedRatio": [0.5], "reward": []},
    {"oldestBlock": "0x1", "gasUsedRatio": [], "reward": []},
    {"oldestBlock": "zz", "gasUsedRatio": [0.5], "reward": [["0x1", "0x2"]]},
    {"oldestBlock": "0x1", "gasUsedRatio": [0.5], "reward": [[]]},
    # Only one of the two requested percentiles came back.
    {"oldestBlock": "0x1", "gasUsedRatio": [0.5], "reward": [["0x1"]]},
])
def test_malformed_response_is_rejected(bad):
    with pytest.raises(ValueError):
        parse_fee_history(bad)


class Node:
    """Stub for send_rpc_request_once: answers from ``results`` in order
    (an Exception instance is raised) and records every call."""

    def __init__(self, monkeypatch, *results):
        self.results = list(results)
        self.calls: list[tuple] = []
        monkeypatch.setattr(fht, "send_rpc_request_once", self)

    async def __call__(self, node_url, method, params=None):
        self.calls.append((node_url, method, params))
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


@pytest.mark.asyncio
async def test_cache_fetches_once_per_validity_period(monkeypatch):
    node = Node(monkeypatch, fee_history([1000] * 3))
    cache = FeeHistoryTipCache(["http://a"], 1, False, validity_seconds=60)
    first = await cache.get()
    second = await cache.get()
    assert first is second
    assert (first.conservative_tip, first.tip, first.latest_block) == (
        100, 1000, 102)
    assert node.calls == [
        ("http://a", "eth_feeHistory", ["0xa", "latest", [25, 50]])]


@pytest.mark.asyncio
async def test_cache_refetches_after_the_validity_period(monkeypatch):
    node = Node(monkeypatch, fee_history([1000]), fee_history([2000]))
    cache = FeeHistoryTipCache(["http://a"], 1, False, validity_seconds=60)
    await cache.get()
    clock = fht.time.monotonic()
    monkeypatch.setattr(fht.time, "monotonic", lambda: clock + 61)
    assert (await cache.get()).tip == 2000
    assert len(node.calls) == 2


@pytest.mark.asyncio
async def test_failing_node_falls_through_to_the_next(monkeypatch):
    node = Node(monkeypatch, RuntimeError("down"), fee_history([1000]))
    cache = FeeHistoryTipCache(["http://a", "http://b"], 1, False)
    assert (await cache.get()).tip == 1000
    assert [call[0] for call in node.calls] == ["http://a", "http://b"]


@pytest.mark.asyncio
async def test_failure_gives_none_and_is_not_retried_at_once(monkeypatch):
    node = Node(monkeypatch, RuntimeError("no such method"))
    cache = FeeHistoryTipCache(["http://a"], 1, False, validity_seconds=60)
    assert await cache.get() is None
    assert await cache.get() is None
    assert len(node.calls) == 1


@pytest.mark.asyncio
async def test_retry_gate_counts_from_the_end_of_a_slow_failure(monkeypatch):
    """A failed fetch that took longer than the validity period (nodes
    running into their deadlines) must still hold the next one back."""
    clock = [1000.0]
    monkeypatch.setattr(fht.time, "monotonic", lambda: clock[0])
    calls = []

    async def slow_failure(node_url, method, params=None):
        calls.append(node_url)
        clock[0] += 6           # longer than the 5 s validity
        raise RuntimeError("timeout")

    monkeypatch.setattr(fht, "send_rpc_request_once", slow_failure)
    cache = FeeHistoryTipCache(["http://a"], 1, False, validity_seconds=5)
    assert await cache.get() is None
    assert await cache.get() is None    # a reader that waited on the lock
    assert len(calls) == 1
    clock[0] += 5                       # one validity period after the end
    assert await cache.get() is None
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_success_clears_the_retry_gate(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(fht.time, "monotonic", lambda: clock[0])
    node = Node(monkeypatch, RuntimeError("down"),
                fee_history([1000]), fee_history([2000]))
    cache = FeeHistoryTipCache(["http://a"], 1, False, validity_seconds=5)
    assert await cache.get() is None
    clock[0] += 5
    assert (await cache.get()).tip == 1000
    # Just past validity: fetched again, not held back by the old failure.
    clock[0] += 5.1
    assert (await cache.get()).tip == 2000
    assert len(node.calls) == 3


@pytest.mark.asyncio
async def test_failure_serves_a_recent_sample_then_none(monkeypatch):
    Node(monkeypatch, fee_history([1000]),
         RuntimeError("down"), RuntimeError("down"))
    cache = FeeHistoryTipCache(["http://a"], 1, False, validity_seconds=5)
    await cache.get()
    clock = fht.time.monotonic()
    monkeypatch.setattr(fht.time, "monotonic", lambda: clock + 10)
    assert (await cache.get()).tip == 1000     # 10s old: still served
    monkeypatch.setattr(fht.time, "monotonic", lambda: clock + 120)
    assert await cache.get() is None           # too old to trust


@pytest.mark.parametrize("chain_id,legacy", [
    (999, False), (998, False), (42161, False), (421614, False), (1, True),
])
@pytest.mark.asyncio
async def test_chains_without_a_usable_tip_send_no_request(
        monkeypatch, chain_id, legacy):
    node = Node(monkeypatch)
    cache = FeeHistoryTipCache(["http://a"], chain_id, legacy)
    assert await cache.get() is None
    assert node.calls == []


# --- public nodes (--gas_price_node_url) ----------------------------------


def public_cache(nodes, fallback=("http://paid",), validity_seconds=60):
    return FeeHistoryTipCache(
        list(nodes), 1, False, validity_seconds=validity_seconds,
        public_nodes=True, fallback_node_urls=list(fallback))


@pytest.mark.asyncio
async def test_public_nodes_need_two_answers_and_the_lower_tip_wins(
        monkeypatch):
    node = Node(monkeypatch,
                fee_history([10**12], oldest=500),   # inflated
                fee_history([1000], oldest=100))
    sample = await public_cache(["http://a", "http://b", "http://c"]).get()
    assert (sample.conservative_tip, sample.tip, sample.latest_block) == (
        100, 1000, 100)
    # The paid node was not asked.
    assert [call[0] for call in node.calls] == ["http://a", "http://b"]


@pytest.mark.asyncio
async def test_public_node_without_data_gives_no_tip(monkeypatch):
    Node(monkeypatch, fee_history([0], [0]), fee_history([1000]))
    sample = await public_cache(["http://a", "http://b"]).get()
    assert (sample.conservative_tip, sample.tip) == (None, None)


@pytest.mark.asyncio
async def test_public_fetch_starts_from_the_next_node_each_time(monkeypatch):
    node = Node(monkeypatch, *[fee_history([1000])] * 4)
    cache = public_cache(["http://a", "http://b", "http://c"])
    await cache.get()
    clock = fht.time.monotonic()
    monkeypatch.setattr(fht.time, "monotonic", lambda: clock + 61)
    await cache.get()
    assert [call[0] for call in node.calls] == [
        "http://a", "http://b", "http://b", "http://c"]


@pytest.mark.asyncio
async def test_failing_public_node_is_skipped_for_the_next_one(monkeypatch):
    node = Node(monkeypatch, RuntimeError("429"),
                fee_history([1000]), fee_history([1200]))
    sample = await public_cache(["http://a", "http://b", "http://c"]).get()
    assert sample.tip == 1000
    assert [call[0] for call in node.calls] == [
        "http://a", "http://b", "http://c"]


@pytest.mark.asyncio
async def test_single_public_answer_is_replaced_by_the_trusted_node(
        monkeypatch):
    node = Node(monkeypatch, fee_history([10**12]), RuntimeError("down"),
                fee_history([1000]))
    sample = await public_cache(["http://a", "http://b"]).get()
    assert sample.tip == 1000
    assert [call[0] for call in node.calls] == [
        "http://a", "http://b", "http://paid"]


@pytest.mark.asyncio
async def test_one_configured_public_node_always_asks_the_trusted_node(
        monkeypatch):
    node = Node(monkeypatch, fee_history([10**12]), fee_history([1000]))
    assert (await public_cache(["http://a"]).get()).tip == 1000
    assert [call[0] for call in node.calls] == ["http://a", "http://paid"]


@pytest.mark.asyncio
async def test_public_and_trusted_nodes_all_failing_gives_none(monkeypatch):
    Node(monkeypatch, RuntimeError("a"), RuntimeError("b"),
         RuntimeError("paid"))
    assert await public_cache(["http://a", "http://b"]).get() is None


# --- voltaire_feesPerGas --------------------------------------------------


async def fees_per_gas(monkeypatch, gas_price, node_tip, sample, chain_id=1):
    async def rpc(_nodes, method, *_a, **_k):
        return {"result": hex(
            gas_price if method == "eth_gasPrice" else node_tip)}

    async def get():
        return sample

    monkeypatch.setattr(ee, "send_rpc_request_to_eth_client", rpc)
    endpoint = ExecutionEndpoint.__new__(ExecutionEndpoint)
    endpoint.chain_id = chain_id
    endpoint.ethereum_node_urls = ["http://a"]
    endpoint.bundle_manager = SimpleNamespace(
        fee_history_tips=SimpleNamespace(get=get))
    result = await endpoint._event_voltaire_feesPerGas(None)
    return (
        int(result["maxFeePerGas"], 16),
        int(result["maxPriorityFeePerGas"], 16),
    )


def buffered(value: int) -> int:
    return math.ceil(value * 1.2)


@pytest.mark.asyncio
async def test_fees_per_gas_without_fee_history_is_the_node_quote(monkeypatch):
    assert await fees_per_gas(monkeypatch, 450_000_000, 8, None) == (
        buffered(450_000_000), buffered(8))


@pytest.mark.asyncio
async def test_fees_per_gas_reports_the_larger_tip(monkeypatch):
    # The mainnet case: the node quotes 8 wei, blocks paid 0.5 gwei. The
    # fee cap grows with the tip, so it stays above maxPriorityFeePerGas.
    sample = SimpleNamespace(tip=500_000_000, latest_block=1)
    max_fee, tip = await fees_per_gas(monkeypatch, 450_000_000, 8, sample)
    assert tip == buffered(500_000_000)
    assert max_fee == buffered(450_000_000 + 500_000_000 - 8)
    assert max_fee > tip


@pytest.mark.asyncio
async def test_fees_per_gas_keeps_a_node_quote_above_the_history(monkeypatch):
    sample = SimpleNamespace(tip=5, latest_block=1)
    assert await fees_per_gas(monkeypatch, 450_000_000, 8, sample) == (
        buffered(450_000_000), buffered(8))


@pytest.mark.asyncio
async def test_fees_per_gas_with_only_empty_blocks_is_the_node_quote(
        monkeypatch):
    sample = SimpleNamespace(tip=None, conservative_tip=None, latest_block=1)
    assert await fees_per_gas(monkeypatch, 450_000_000, 8, sample) == (
        buffered(450_000_000), buffered(8))


@pytest.mark.asyncio
async def test_fees_per_gas_on_arbitrum_reports_no_tip(monkeypatch):
    sample = SimpleNamespace(tip=500_000_000, latest_block=1)
    assert await fees_per_gas(
        monkeypatch, 10_000_000, 0, sample, chain_id=42161,
    ) == (buffered(10_000_000), 0)
