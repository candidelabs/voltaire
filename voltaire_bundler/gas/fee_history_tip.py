"""Priority fee that recent blocks actually paid, from ``eth_feeHistory``.

Why this exists next to ``eth_maxPriorityFeePerGas``: geth builds that
quote from the *cheapest* few transactions of each recent block. On
Ethereum mainnet those are often private or builder-own transactions
that pay the builder some other way and carry a tip of a few wei, so the
node quotes single-digit-wei tips that no builder picks a public
transaction up for. A bundle tx priced off that quote can sit pending
until the userops in it expire.

``eth_feeHistory`` reports, per block, the tip at a chosen percentile of
the gas used. The 50th percentile is what half of the included gas paid
at least, which a handful of near-zero transactions cannot drag down.
The value served here is the median of that figure over the last
``_BLOCK_COUNT`` blocks, so one unusual block does not set it either.

Used in two places:

- ``voltaire_feesPerGas`` reports the larger of this and the node's
  quote, so userops arrive carrying a tip that can land.
- the bundle sender switches to it once a bundle tx has stayed pending
  for a few blocks at the node's quote (see
  ``BundlerManager._market_tip_for_pending_bundle``).

Fetched on demand and reused for ``validity_seconds``; nothing is polled
in the background, so a bundler whose bundles land at the node's quote
and whose users do not call ``voltaire_feesPerGas`` never sends this RPC.
Every failure is soft: ``get`` returns None (or a recent earlier sample)
and the callers carry on with the node's quote.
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

# Percentile of each block's gas, by tip. See the module docstring.
_REWARD_PERCENTILE = 50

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
    """One ``eth_feeHistory`` sample."""
    # Median over the sampled non-empty blocks of the tip at the
    # ``_REWARD_PERCENTILE`` percentile, in wei. 0 when every sampled
    # block was empty.
    tip: int
    # Number of the newest block in the sample. The bundle sender counts
    # how many blocks a bundle tx has stayed pending with it.
    latest_block: int
    fetched_at_monotonic: float


def parse_fee_history(result: Any) -> tuple[int, int]:
    """``(tip, latest_block)`` from an ``eth_feeHistory`` result. Raises
    ValueError on a response that does not have the expected shape, so
    the caller treats it as that node's failure."""
    try:
        oldest_block = int(result["oldestBlock"], 16)
        gas_used_ratios = result["gasUsedRatio"]
        rewards = result["reward"]
        if not gas_used_ratios or len(rewards) != len(gas_used_ratios):
            raise ValueError("reward and gasUsedRatio lengths differ")
        tips = [
            int(block_rewards[0], 16)
            for block_rewards, ratio in zip(rewards, gas_used_ratios)
            # An empty block has no transactions to take a percentile
            # of, and nodes report 0 for it; counting those would pull
            # the median to zero on a quiet chain.
            if ratio > 0
        ]
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise ValueError(
            f"malformed eth_feeHistory response: {result!r}") from exc
    # median_low keeps the result one of the observed values (an int).
    tip = statistics.median_low(tips) if tips else 0
    return tip, oldest_block + len(gas_used_ratios) - 1


class FeeHistoryTipCache:
    """On-demand, time-bounded cache of ``FeeHistoryTip``."""

    def __init__(
        self,
        ethereum_node_urls: list[str],
        chain_id: int,
        is_legacy_mode: bool,
        validity_seconds: float = DEFAULT_VALIDITY_SECONDS,
    ):
        self._ethereum_node_urls = ethereum_node_urls
        self._validity = validity_seconds
        # Legacy transactions carry no tip at all.
        self.enabled = not (
            is_legacy_mode or chain_id in _CHAINS_WITHOUT_USABLE_TIP
        )
        self._sample: FeeHistoryTip | None = None
        # One fetch at a time; readers that arrive meanwhile wait for it
        # and then find a fresh sample.
        self._lock = asyncio.Lock()
        # When the last fetch was started. A failed fetch is not retried
        # until ``validity_seconds`` later, so a node without
        # eth_feeHistory is asked at that cadence and not per request.
        self._last_attempt_monotonic: float | None = None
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
            now = time.monotonic()
            if (
                self._last_attempt_monotonic is not None
                and now - self._last_attempt_monotonic < self._validity
            ):
                # The last fetch failed moments ago; do not hammer.
                return self._usable_after_failure()
            self._last_attempt_monotonic = now
            try:
                tip, latest_block = await self._fetch()
            except Exception as exc:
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
            self._sample = FeeHistoryTip(
                tip=tip,
                latest_block=latest_block,
                fetched_at_monotonic=time.monotonic(),
            )
            return self._sample

    async def _fetch(self) -> tuple[int, int]:
        """Ask the nodes one at a time, primary first, each under its
        own deadline. Raises the last node's error if all of them fail."""
        last_exc: Exception | None = None
        for node_url in self._ethereum_node_urls:
            try:
                result = await asyncio.wait_for(
                    send_rpc_request_once(
                        node_url,
                        "eth_feeHistory",
                        [hex(_BLOCK_COUNT), "latest", [_REWARD_PERCENTILE]],
                    ),
                    timeout=_PER_NODE_TIMEOUT_SECONDS,
                )
                return parse_fee_history(result)
            except Exception as exc:
                last_exc = exc
        if last_exc is None:
            raise ValueError("no ethereum node URL configured")
        raise last_exc
