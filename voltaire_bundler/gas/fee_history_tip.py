"""Priority fee that recent blocks actually paid, from ``eth_feeHistory``.

Why this exists next to ``eth_maxPriorityFeePerGas``: geth builds that
quote from the *cheapest* few transactions of each recent block. On
Ethereum mainnet those are often private or builder-own transactions
that pay the builder some other way and carry a tip of a few wei, so the
node quotes single-digit-wei tips that no builder picks a public
transaction up for. A bundle tx priced off that quote can sit pending
until the userops in it expire.

``eth_feeHistory`` reports, per block, the tip at chosen percentiles of
the gas used, which a handful of near-zero transactions cannot drag
down. Two percentiles are served, each as the median of that figure over
the last ``_BLOCK_COUNT`` blocks, so one unusual block does not set them
either:

- the typical tip (50th percentile): ``voltaire_feesPerGas`` reports the
  larger of this and the node's quote, so userops arrive carrying a tip
  that can land.
- the conservative tip (25th percentile): what the bundler itself
  works with. The bundle sender bids the lower of this and the node's
  quote first and moves to the higher of the two once the bundle tx has
  stayed pending for a few blocks (see
  ``BundlerManager._bundle_tip_quote``), and a submitted userop only has
  to cover the lower of the two (``GasManager.verify_gas_fees_and_get_price``).
  The node's quote is not always the lower one: on mainnet it is a few
  wei against 0.001 gwei here, on OP Mainnet it is a configured 0.001
  gwei suggestion against 0.000001 gwei actually paid. Users are quoted
  the typical figure and the bundler bids below it, so it keeps the
  difference when the lower bid lands.

Fetched on demand and reused for ``validity_seconds``; nothing is polled
in the background, so an idle bundler never sends this RPC and a busy
one sends it at most once per validity period.
Every failure is soft: ``get`` returns None (or a recent earlier sample)
and the callers carry on with the node's quote.

Public-node mode (``--gas_price_node_url``): the request goes to the
same untrusted public endpoints as the gas-price cache, so the paid
provider is spared it. A public node's answer is never used alone: each
fetch asks two different nodes (the starting node rotates per fetch) and
takes the LOWER of the two tips. The figure only ever raises a tip above
the node's quote, so the worst a wrong or hostile node can then do is
lower it back towards that quote; pushing it up, which would cost the
bundler and every user of ``voltaire_feesPerGas``, takes two nodes
agreeing. Honest nodes at the same block return identical values, and a
block apart on a fast chain they differ by a few percent. When fewer
than two public nodes answer (or only one is configured) the bundler's
own trusted nodes are asked instead, and their answer is used as is.
The gas-price cache's outlier clamp is not reused here because it
compares against the previous sample, and this cache is fetched on
demand: the previous sample can be hours old.
"""
from __future__ import annotations

import asyncio
import logging
import statistics
import time
from dataclasses import dataclass
from typing import Any

from voltaire_bundler.utils.eth_client_utils import send_rpc_request_once


# Blocks sampled per request. Enough that one odd block cannot set the
# median, few enough that the value follows the market within a couple
# of minutes on a 12 s chain.
_BLOCK_COUNT = 10

# Percentiles of each block's gas, by tip, requested in one call.
#
# The typical one is what half of the included gas paid at least, and is
# what voltaire_feesPerGas reports: userops then carry a tip that lands
# in an ordinary block.
#
# The conservative one is what the bundler itself bids for a bundle tx
# that is stuck at the node's quote: the least that still got a quarter
# of the gas in. Measured on mainnet (Dec 2026), minutes apart, it was
# 0.001 gwei (geth's default builder minimum) and then 0.0003 gwei,
# with the 50th steady at 0.01 gwei and the 10th at 3,000 wei (private
# transactions, not a usable bid). So it moves, and can dip under what
# every builder accepts; the 12.5% replacement steps and their ceiling
# (--bundle_tip_cap_multiplier times this tip) take over from there.
# The gap between the two percentiles is the bundler's margin when
# userops were priced from voltaire_feesPerGas.
_TYPICAL_PERCENTILE = 50
_CONSERVATIVE_PERCENTILE = 25
_PERCENTILES = [_CONSERVATIVE_PERCENTILE, _TYPICAL_PERCENTILE]

# How long one sample is reused. The figure only changes when a block
# lands, and it is a 10-block median, so a few seconds of age is nothing.
DEFAULT_VALIDITY_SECONDS = 5.0

# Per-node deadline for one eth_feeHistory. A bundle round waits on this
# while a bundle tx is pending, so it is kept short; a node that misses
# it is skipped for this fetch.
_PER_NODE_TIMEOUT_SECONDS = 3.0

# After a failed fetch an earlier sample is still served while it is
# younger than this. Past it the callers get None and fall back to the
# node's quote.
_STALE_AFTER_SECONDS = 60.0

# Chains where the figure is not used: HyperEVM has no priority fee, and
# Arbitrum's sequencer ignores tips (first come, first served).
_CHAINS_WITHOUT_USABLE_TIP: frozenset[int] = frozenset(
    {999, 998, 42161, 421614})


@dataclass(frozen=True)
class FeeHistoryTip:
    """One ``eth_feeHistory`` sample. Both tips are the median, over the
    sampled non-empty blocks, of the tip at one percentile of the block's
    gas, in wei. Both are None when every sampled block was empty: that
    says nothing about what a transaction has to pay (the chain may
    still enforce a minimum), so callers keep the node's quote."""
    # At ``_TYPICAL_PERCENTILE``: reported by voltaire_feesPerGas.
    tip: int | None
    # At ``_CONSERVATIVE_PERCENTILE``: bid by the bundle sender and
    # enforced on submitted userops.
    conservative_tip: int | None
    # Number of the newest block in the sample. The bundle sender counts
    # how many blocks a bundle tx has stayed pending with it.
    latest_block: int
    fetched_at_monotonic: float


# What one node's answer parses to:
# (conservative_tip, tip, latest_block).
_Answer = tuple[int | None, int | None, int]


def parse_fee_history(result: Any) -> _Answer:
    """``(conservative_tip, tip, latest_block)`` from an
    ``eth_feeHistory`` result requested with ``_PERCENTILES``. Raises
    ValueError on a response that does not have the expected shape, so
    the caller treats it as that node's failure."""
    try:
        oldest_block = int(result["oldestBlock"], 16)
        gas_used_ratios = result["gasUsedRatio"]
        rewards = result["reward"]
        if not gas_used_ratios or len(rewards) != len(gas_used_ratios):
            raise ValueError("reward and gasUsedRatio lengths differ")
        per_block = [
            (int(block_rewards[0], 16), int(block_rewards[1], 16))
            for block_rewards, ratio in zip(rewards, gas_used_ratios)
            # An empty block has no transactions to take a percentile
            # of, and nodes report 0 for it; counting those would pull
            # the median to zero on a quiet chain.
            if ratio > 0
        ]
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise ValueError(
            f"malformed eth_feeHistory response: {result!r}") from exc
    latest_block = oldest_block + len(gas_used_ratios) - 1
    if not per_block:
        return None, None, latest_block
    # median_low keeps each result one of the observed values (an int).
    conservative_tip = statistics.median_low([low for low, _ in per_block])
    tip = statistics.median_low([typical for _, typical in per_block])
    return conservative_tip, tip, latest_block


def _lower(first: int | None, second: int | None) -> int | None:
    """The lower of two nodes' tips; None (no data) if either has none."""
    if first is None or second is None:
        return None
    return min(first, second)


class FeeHistoryTipCache:
    """On-demand, time-bounded cache of ``FeeHistoryTip``."""

    def __init__(
        self,
        ethereum_node_urls: list[str],
        chain_id: int,
        is_legacy_mode: bool,
        validity_seconds: float = DEFAULT_VALIDITY_SECONDS,
        public_nodes: bool = False,
        fallback_node_urls: list[str] | None = None,
    ):
        """``public_nodes`` marks ``ethereum_node_urls`` as untrusted
        public endpoints, and ``fallback_node_urls`` are the trusted
        nodes asked when fewer than two of those answer. Same meaning as
        on GasPriceCache; see the module docstring."""
        self._ethereum_node_urls = ethereum_node_urls
        self._public_nodes = public_nodes
        self._fallback_node_urls = list(fallback_node_urls or [])
        # Index of the public node the next fetch starts from.
        self._next_start = 0
        self._validity = validity_seconds
        # Legacy transactions carry no tip at all.
        self.enabled = not (
            is_legacy_mode or chain_id in _CHAINS_WITHOUT_USABLE_TIP
        )
        self._sample: FeeHistoryTip | None = None
        # One fetch at a time; readers that arrive meanwhile wait for it
        # and then find a fresh sample.
        self._lock = asyncio.Lock()
        # When the last failed fetch FINISHED; None after a success. A
        # failed fetch is not retried until ``validity_seconds`` later,
        # so a node without eth_feeHistory is asked at that cadence and
        # not per request. Measured from the end, not the start: a
        # failure can take longer than the validity period (several
        # nodes, each running into its deadline), and a reader that
        # waited on the lock through it must not start another one.
        self._last_failure_monotonic: float | None = None
        # Consecutive failed fetches; drives the log-on-state-change below.
        self._failures = 0

    def _fresh(self) -> FeeHistoryTip | None:
        sample = self._sample
        if sample is None:
            return None
        if time.monotonic() - sample.fetched_at_monotonic <= self._validity:
            return sample
        return None

    def _usable_after_failure(self) -> FeeHistoryTip | None:
        sample = self._sample
        if sample is None:
            return None
        age = time.monotonic() - sample.fetched_at_monotonic
        return sample if age <= _STALE_AFTER_SECONDS else None

    async def get(self) -> FeeHistoryTip | None:
        """The current sample, fetching if the cached one is older than
        the validity period. Never raises: None means "not available,
        use the node's quote" (chain or mode without a usable tip, or
        every node failed and no recent sample is cached)."""
        if not self.enabled:
            return None
        sample = self._fresh()
        if sample is not None:
            return sample
        async with self._lock:
            sample = self._fresh()
            if sample is not None:
                return sample
            if (
                self._last_failure_monotonic is not None
                and time.monotonic() - self._last_failure_monotonic
                < self._validity
            ):
                # The last fetch failed moments ago; do not hammer.
                return self._usable_after_failure()
            try:
                conservative_tip, tip, latest_block = await self._fetch()
            except Exception as exc:
                self._last_failure_monotonic = time.monotonic()
                self._failures += 1
                if self._failures == 1:
                    # %r: str() of a TimeoutError is empty.
                    logging.warning(
                        "eth_feeHistory failed on every node (%r); pricing "
                        "tips from eth_maxPriorityFeePerGas alone until it "
                        "answers again.", exc,
                    )
                return self._usable_after_failure()
            if self._failures:
                logging.info(
                    "eth_feeHistory answered again after %d failed fetches.",
                    self._failures,
                )
                self._failures = 0
            self._last_failure_monotonic = None
            self._sample = FeeHistoryTip(
                tip=tip,
                conservative_tip=conservative_tip,
                latest_block=latest_block,
                fetched_at_monotonic=time.monotonic(),
            )
            return self._sample

    async def _ask(self, node_url: str) -> _Answer:
        """One node's parsed answer, under the per-node deadline."""
        result = await asyncio.wait_for(
            send_rpc_request_once(
                node_url,
                "eth_feeHistory",
                [hex(_BLOCK_COUNT), "latest", _PERCENTILES],
            ),
            timeout=_PER_NODE_TIMEOUT_SECONDS,
        )
        return parse_fee_history(result)

    async def _first_answer(self, node_urls: list[str]) -> _Answer:
        """Ask trusted nodes one at a time, primary first. Raises the
        last node's error if all of them fail."""
        last_exc: Exception | None = None
        for node_url in node_urls:
            try:
                return await self._ask(node_url)
            except Exception as exc:
                last_exc = exc
        if last_exc is None:
            raise ValueError("no ethereum node URL configured")
        raise last_exc

    async def _fetch(self) -> _Answer:
        if not self._public_nodes:
            return await self._first_answer(self._ethereum_node_urls)

        # Public nodes: two answers from two different nodes, starting
        # one position further along the list on every fetch so the
        # load is spread and no single node is always one of the two.
        count = len(self._ethereum_node_urls)
        start = self._next_start % count
        self._next_start = start + 1
        order = (
            self._ethereum_node_urls[start:] + self._ethereum_node_urls[:start]
        )
        answers: list[_Answer] = []
        last_exc: Exception | None = None
        for node_url in order:
            try:
                answers.append(await self._ask(node_url))
            except Exception as exc:
                last_exc = exc
                continue
            if len(answers) == 2:
                # Lower tips (see the module docstring), and the lower
                # block number to go with them: a node claiming a block
                # far ahead must not be able to set the head the bundle
                # sender counts pending blocks from.
                first, second = answers
                return (
                    _lower(first[0], second[0]),
                    _lower(first[1], second[1]),
                    min(first[2], second[2]),
                )
        # A single public answer is not used alone; the trusted nodes
        # decide instead.
        if self._fallback_node_urls:
            return await self._first_answer(self._fallback_node_urls)
        if last_exc is not None:
            raise last_exc
        raise ValueError(
            "eth_feeHistory: fewer than two public nodes answered and no "
            "trusted node is configured to confirm the value"
        )
