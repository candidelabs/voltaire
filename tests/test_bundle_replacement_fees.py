"""Bundle-tx replacement pricing.

While a bundler EOA's nonce has not advanced, every bundle tx it sends
competes with the one already pending at that nonce. These pin:

- replacement_fee_floor / replacement_fees: a re-priced tx is never below
  the pending one, and is a full replacement step (12.5%, at least 1 wei)
  above it on BOTH the fee cap and the tip whenever it differs
- send_bundle applies that across rounds, re-broadcasts the identical tx
  when nothing changed, and bumps when only the bundle content changed
- giving up on a userop resets the fee multiplier only once the nonce
  has actually moved on
- --bundle_tip_cap_multiplier bounds the tip: neither the replacement
  steps nor the 30%-per-retry multiplier take it past N times the normal
  tip, and it never drops below the pending one. In legacy mode the same
  multiple bounds gasPrice
- a replacement's fee cap is at least twice the node's gas price, so one
  replacement outlasts a rising base fee and the tip stops stepping
- "already known" for the identical pending tx does not raise fees until
  it has been pending STUCK_REBROADCAST_PATIENCE_S
- EntryPoints sharing a bundler key take turns on its nonce instead of
  replacing each other's bundle
- with an eth_feeHistory tip available, a bundle tx is first sent at the
  lower of it and the node's tip quote, and re-priced from the higher of
  the two once it is still pending after FEE_HISTORY_TIP_AFTER_BLOCKS
  blocks or a pool refused it; an eth_feeHistory tip stays within what
  the userops pay or the subsidy ceiling

The scenario is the Sepolia one: base fee rising a few percent per round
and a 2-3 wei tip, where a plain re-quote is a few percent dearer on the
fee cap and identical on the tip, and every pool refuses it.
"""
from __future__ import annotations

import asyncio
import math
from types import SimpleNamespace

import pytest
from eth_account.typed_transactions import TypedTransaction
from hexbytes import HexBytes
import rlp

import voltaire_bundler.bundle.bundle_manager as bm
from voltaire_bundler.bundle.bundle_manager import (
    BundlerManager,
    SentBundleFees,
    bundle_cost_ceiling,
    replacement_fee_floor,
    replacement_fees,
)

# Well-known anvil dev account #0; nothing is ever sent with it.
BUNDLER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
PRIVATE_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ENTRYPOINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
ENTRYPOINT_V9 = "0x433709009B8330FDa32311DF1C2AFA402eD8D009"
ALREADY_KNOWN = {"code": -32000, "message": "already known"}
UNDERPRICED = {"code": -32000, "message": "replacement transaction underpriced"}


def quoted(gas_price: int, bump_percent: int = 100) -> int:
    """The fee cap send_bundle derives from a node quote: the default
    110% multiplier times the underpriced-replacement multiplier, with
    send_bundle's own float arithmetic (so 100,000 gives 110,001)."""
    return math.ceil(gas_price * (110 / 100) * (bump_percent / 100))


def test_floor_is_twelve_and_a_half_percent_rounded_up():
    assert replacement_fee_floor(1000) == 1125
    assert replacement_fee_floor(189171) == 212818  # ceil(212817.375)
    # Clears a strict ">10%" replacement rule, not just ">=10%".
    for fee in (1, 2, 3, 7, 10, 99, 10**9, 10**18 + 1):
        assert replacement_fee_floor(fee) * 10 > fee * 11


def test_floor_moves_single_digit_tips_by_at_least_one_wei():
    assert replacement_fee_floor(0) == 1
    assert replacement_fee_floor(1) == 2
    assert replacement_fee_floor(3) == 4


def test_no_pending_tx_uses_the_quote():
    assert replacement_fees(None, 7, 1000, 3) == (1000, 3)


def test_pending_tx_at_another_nonce_is_ignored():
    last = SentBundleFees(nonce=6, max_fee_per_gas=5000, max_priority_fee_per_gas=9)
    assert replacement_fees(last, 7, 1000, 3) == (1000, 3)


def test_quote_at_or_below_pending_reuses_pending_fees():
    last = SentBundleFees(nonce=7, max_fee_per_gas=1000, max_priority_fee_per_gas=3)
    assert replacement_fees(last, 7, 1000, 3) == (1000, 3)
    # The quote dropped (the log shows 0x6dd29 followed by 0x5cce9):
    # never sign below what is already pending.
    assert replacement_fees(last, 7, 800, 2) == (1000, 3)


def test_slightly_higher_quote_is_lifted_to_a_full_replacement():
    # +2.2% on the fee cap, same tip: what every pool refused on Sepolia.
    last = SentBundleFees(nonce=7, max_fee_per_gas=189171, max_priority_fee_per_gas=3)
    assert replacement_fees(last, 7, 193381, 3) == (212818, 4)


def test_higher_tip_alone_also_lifts_the_fee_cap():
    last = SentBundleFees(nonce=7, max_fee_per_gas=1000, max_priority_fee_per_gas=3)
    assert replacement_fees(last, 7, 1000, 5) == (1125, 5)


def test_quote_far_above_pending_is_kept():
    last = SentBundleFees(nonce=7, max_fee_per_gas=1000, max_priority_fee_per_gas=3)
    assert replacement_fees(last, 7, 5000, 3) == (5000, 4)
    assert replacement_fees(last, 7, 5000, 50) == (5000, 50)


def test_force_bump_lifts_an_unchanged_quote():
    last = SentBundleFees(nonce=7, max_fee_per_gas=1000, max_priority_fee_per_gas=3)
    assert replacement_fees(last, 7, 900, 3, force_bump=True) == (1125, 4)


def test_legacy_mode_has_no_tip_to_bump():
    last = SentBundleFees(nonce=7, max_fee_per_gas=1000, max_priority_fee_per_gas=None)
    assert replacement_fees(last, 7, 1000, None) == (1000, None)
    assert replacement_fees(last, 7, 1010, None) == (1125, None)


# --- tip ceiling ----------------------------------------------------------


def test_tip_cap_is_a_multiple_of_the_normal_tip():
    assert bundle_cost_ceiling(2, 110, 5) == 15           # ceil(2.2) = 3, times 5
    assert bundle_cost_ceiling(10**9, 110, 5) == 5_500_000_000
    assert bundle_cost_ceiling(10**9, 100, 5) == 5 * 10**9
    assert bundle_cost_ceiling(0, 110, 5) == 5            # normal tip is at least 1
    assert bundle_cost_ceiling(2, 110, 0) is None         # 0 disables the ceiling


def test_cap_stops_the_replacement_bump():
    last = SentBundleFees(nonce=7, max_fee_per_gas=1000, max_priority_fee_per_gas=14)
    # Uncapped the bump would give 16.
    assert replacement_fees(last, 7, 1200, 3) == (1200, 16)
    assert replacement_fees(last, 7, 1200, 3, max_tip=15) == (1200, 15)


def test_at_the_cap_a_replacement_keeps_the_pending_tip():
    last = SentBundleFees(nonce=7, max_fee_per_gas=1000, max_priority_fee_per_gas=15)
    # The fee cap still moves a full step; only the tip is held.
    assert replacement_fees(last, 7, 1010, 3, max_tip=15) == (1125, 15)
    assert replacement_fees(
        last, 7, 1000, 3, force_bump=True, max_tip=15) == (1125, 15)


def test_cap_never_pushes_the_tip_below_the_pending_one():
    # The quote fell after the tip had climbed: the ceiling is now under
    # the pending tip. A lower tip would be refused by every pool.
    last = SentBundleFees(nonce=7, max_fee_per_gas=1000, max_priority_fee_per_gas=15)
    assert replacement_fees(last, 7, 1000, 2, max_tip=10) == (1000, 15)
    assert replacement_fees(last, 7, 1200, 2, max_tip=10) == (1200, 15)


def test_cap_applies_to_a_first_send_too():
    # Reached via the 30%-per-retry multiplier, not via a replacement.
    assert replacement_fees(None, 7, 1000, 19, max_tip=15) == (1000, 15)
    last = SentBundleFees(nonce=6, max_fee_per_gas=1, max_priority_fee_per_gas=1)
    assert replacement_fees(last, 7, 1000, 19, max_tip=15) == (1000, 15)


def test_cap_leaves_legacy_mode_alone():
    last = SentBundleFees(nonce=7, max_fee_per_gas=1000, max_priority_fee_per_gas=None)
    assert replacement_fees(last, 7, 1010, None, max_tip=15) == (1125, None)


# --- send_bundle across rounds ------------------------------------------


class Harness:
    """A BundlerManager with every network edge of send_bundle stubbed.

    ``gas_price`` / ``tip`` are what the node quotes, ``nonce`` what
    eth_getTransactionCount returns, ``call_data`` the bundle. Every
    signed tx handed to the broadcast is decoded into ``sent``.
    """

    def __init__(self, monkeypatch):
        self.gas_price = 100_000
        self.tip = 2
        self.nonce = 7
        self.call_data = "0x1234"
        self.broadcast_result: dict | None = None  # None = accept
        # What eth_feeHistory shows: None = unavailable, else
        # (conservative tip recent blocks paid, latest block number).
        self.fee_history: tuple[int, int] | None = None
        # What eth_blockNumber returns: "sample" = the fee-history
        # sample's block (a perfectly fresh sample), None = the read
        # fails, else that block number.
        self.chain_head: int | str | None = "sample"
        self.sent: list[dict] = []
        self.raw: list[str] = []

        manager = BundlerManager.__new__(BundlerManager)
        manager.chain_id = 11155111
        manager.is_legacy_mode = False
        manager.conditional_rpc = None
        manager.flashbots_protect_node_urls = None
        manager.ethereum_node_urls = ["http://node"]
        manager.bundle_node_urls = ["http://node"]
        manager.max_fee_per_gas_percentage_multiplier = 110
        manager.max_priority_fee_per_gas_percentage_multiplier = 110
        manager.gas_price_percentage_multiplier = {}
        manager.last_sent_bundle_fees = {}
        manager.bundle_tip_cap_multiplier = 5
        manager._send_locks = {}
        manager._deferred_entrypoints = {}
        # Two EntryPoints on the same bundler key; v6 not configured.
        self.mempool = SimpleNamespace(entrypoint=ENTRYPOINT)
        self.mempool_v9 = SimpleNamespace(entrypoint=ENTRYPOINT_V9)
        manager.local_mempool_manager_v6 = None
        manager.local_mempool_manager_v7 = self.mempool
        manager.local_mempool_manager_v8 = SimpleNamespace(entrypoint="0x08")
        manager.local_mempool_manager_v9 = self.mempool_v9
        manager.user_operations_to_monitor_v6 = {}
        manager.user_operations_to_monitor_v7 = {}
        manager.user_operations_to_monitor_v8 = {}
        manager.user_operations_to_monitor_v9 = {}
        manager.gas_price_cache = SimpleNamespace(get_snapshot=self._snapshot)
        manager.fee_history_tips = SimpleNamespace(get=self._fee_history)
        manager._read_chain_head = self._chain_head
        manager._secret_for_mempool = lambda _m: (BUNDLER, PRIVATE_KEY)
        manager.create_bundle_calldata_and_estimate_gas = self._calldata
        manager.bundle_transaction_gas = lambda gas: gas
        manager.broadcast_raw_transaction = self._broadcast
        self.monitor_hashes: list[str] = []
        manager.update_monitor_status_transation_hash = (
            lambda _ops, tx_hash: self.monitor_hashes.append(tx_hash))
        monkeypatch.setattr(bm, "send_rpc_request_to_eth_client", self._rpc)
        monkeypatch.setattr(
            BundlerManager, "update_included_status",
            staticmethod(lambda *_a: None),
        )
        self.manager = manager
        self.ops = [SimpleNamespace(
            user_operation_hash="0x" + "a7" * 32,
            max_fee_per_gas=10**12,
            max_priority_fee_per_gas=2,
            sender_address="0x" + "aa" * 20,
            factory_address_lowercase=None,
            paymaster_address_lowercase=None,
        )]
        self.ops_v9 = [SimpleNamespace(
            user_operation_hash="0x" + "a9" * 32,
            max_fee_per_gas=10**12,
            max_priority_fee_per_gas=2,
            sender_address="0x" + "bb" * 20,
            factory_address_lowercase=None,
            paymaster_address_lowercase=None,
        )]

    async def _snapshot(self):
        return SimpleNamespace(
            max_fee_per_gas=self.gas_price,
            max_priority_fee_per_gas=self.tip,
        )

    async def _fee_history(self):
        if self.fee_history is None:
            return None
        tip, latest_block = self.fee_history
        # The typical tip (quoted to users) is far higher; the bundle
        # sender must not bid it.
        return SimpleNamespace(
            conservative_tip=tip, tip=tip * 1000, latest_block=latest_block)

    async def _chain_head(self):
        if self.chain_head == "sample":
            return None if self.fee_history is None else self.fee_history[1]
        return self.chain_head

    async def _calldata(self, *_a):
        return self.call_data, 500_000, None, []

    async def _rpc(self, _nodes, method, *_a, **_k):
        assert method == "eth_getTransactionCount"
        return {"result": hex(self.nonce)}

    async def _broadcast(self, raw_transaction, is_rebroadcast=False):
        self.raw.append(raw_transaction)
        if self.manager.is_legacy_mode:
            # Legacy tx: rlp([nonce, gasPrice, gas, to, value, data, v, r, s])
            fields = rlp.decode(bytes(HexBytes(raw_transaction)))
            self.sent.append({
                "nonce": int.from_bytes(fields[0], "big"),
                "fee": int.from_bytes(fields[1], "big"),
                "tip": None,
                "to": "0x" + fields[3].hex(),
            })
        else:
            tx = TypedTransaction.from_bytes(
                HexBytes(raw_transaction)).as_dict()
            self.sent.append({
                "nonce": tx["nonce"],
                "fee": tx["maxFeePerGas"],
                "tip": tx["maxPriorityFeePerGas"],
                "to": "0x" + bytes(tx["to"]).hex(),
            })
        if self.broadcast_result is not None:
            result, self.broadcast_result = self.broadcast_result, None
            return result
        return {"result": "0x" + "11" * 32}

    async def send(self):
        await self.manager.send_bundle(self.ops, self.mempool, 0)

    async def send_v9(self):
        await self.manager.send_bundle(self.ops_v9, self.mempool_v9, 0)

    def fees(self) -> list[tuple[int, int | None]]:
        return [(tx["fee"], tx["tip"]) for tx in self.sent]


@pytest.fixture
def harness(monkeypatch):
    return Harness(monkeypatch)


@pytest.mark.asyncio
async def test_first_send_uses_the_quote(harness):
    await harness.send()
    assert harness.fees() == [(quoted(100_000), 3)]
    assert harness.sent[0]["nonce"] == 7


@pytest.mark.asyncio
async def test_rising_base_fee_resend_is_a_valid_replacement(harness):
    await harness.send()
    harness.gas_price = 103_000  # +3%: the quote alone is below the 10% rule
    await harness.send()

    first, second = harness.sent
    assert quoted(103_000) * 10 < first["fee"] * 11
    # Not just the 12.5% floor: twice the node's gas price, so the next
    # rising blocks do not force another replacement.
    assert second["fee"] == 206_000 > replacement_fee_floor(first["fee"])
    assert second["tip"] == 4
    assert second["fee"] * 10 > first["fee"] * 11
    assert second["tip"] * 10 > first["tip"] * 11


@pytest.mark.asyncio
async def test_one_replacement_settles_a_slow_climb(harness):
    # Base fee +4% a round for ten rounds (+48% in all). The first
    # replacement lands at twice the market, so every later round finds
    # the pending tx still ahead of the quote and re-sends it untouched:
    # one tip step in total, not one per round.
    await harness.send()
    for _ in range(10):
        harness.gas_price = int(harness.gas_price * 1.04)
        await harness.send()

    distinct = list(dict.fromkeys(harness.raw))
    assert len(distinct) == 2
    assert [tx["tip"] for tx in harness.sent] == [3] + [4] * 10
    # The pending cap is still above the base fee after the whole climb.
    assert harness.sent[-1]["fee"] > harness.gas_price


@pytest.mark.asyncio
async def test_a_second_replacement_follows_once_the_market_doubles(harness):
    await harness.send()
    harness.gas_price = 104_000
    await harness.send()              # cap 208,000
    harness.gas_price = 200_000       # quote 220,000 overtakes it
    await harness.send()

    first, second, third = harness.sent
    assert third["fee"] == 400_000    # 2x the new gas price
    assert third["fee"] * 10 > second["fee"] * 11
    assert third["tip"] == 5


@pytest.mark.asyncio
async def test_unchanged_quote_rebroadcasts_the_identical_tx(harness):
    await harness.send()
    await harness.send()
    harness.gas_price = 90_000  # quote dropped: still the same tx
    await harness.send()

    assert harness.raw[0] == harness.raw[1] == harness.raw[2]


@pytest.mark.asyncio
async def test_changed_bundle_at_same_quote_is_bumped(harness):
    # The next userop's bundle after giving up on the previous one: same
    # nonce, same quote, different calldata. It must outbid the tx that
    # is still pending, not match it.
    await harness.send()
    harness.call_data = "0x5678"
    await harness.send()

    first, second = harness.sent
    assert harness.raw[0] != harness.raw[1]
    assert (second["fee"], second["tip"]) == (200_000, 4)
    assert second["fee"] * 10 > first["fee"] * 11


@pytest.mark.asyncio
async def test_new_nonce_starts_from_the_quote_again(harness):
    await harness.send()
    harness.gas_price = 103_000
    await harness.send()
    harness.nonce = 8  # the bundle landed
    await harness.send()

    assert harness.sent[2]["nonce"] == 8
    assert harness.fees()[2] == (quoted(103_000), 3)


@pytest.mark.asyncio
async def test_refused_send_is_not_recorded_as_pending(harness):
    harness.broadcast_result = {"error": {"code": -32000, "message": "invalid sender"}}
    await harness.send()
    assert harness.manager.last_sent_bundle_fees == {}

    harness.gas_price = 101_000
    await harness.send()
    # Nothing is pending, so the plain quote is used.
    assert harness.fees()[1] == (quoted(101_000), 3)


# --- "already known" / refused sends -------------------------------------


@pytest.mark.asyncio
async def test_already_known_for_the_pending_tx_does_not_raise_fees(harness):
    # 12 s blocks, 6 s re-send: the tx is simply waiting for a block.
    await harness.send()
    for _ in range(3):
        harness.broadcast_result = {"error": ALREADY_KNOWN}
        await harness.send()

    assert len(set(harness.raw)) == 1
    assert harness.manager.gas_price_percentage_multiplier == {}
    assert harness.manager.last_sent_bundle_fees[BUNDLER].max_priority_fee_per_gas == 3
    # The userops keep pointing at the pending tx's real hash.
    assert harness.monitor_hashes[-1] == bm._raw_tx_hash(harness.raw[0])


@pytest.mark.asyncio
async def test_pending_tx_past_patience_gets_one_replacement_step(harness):
    await harness.send()
    record = harness.manager.last_sent_bundle_fees[BUNDLER]
    record.sent_at -= bm.STUCK_REBROADCAST_PATIENCE_S + 1
    harness.broadcast_result = {"error": ALREADY_KNOWN}
    await harness.send()

    first, refused, replaced = harness.sent
    assert harness.raw[0] == harness.raw[1] != harness.raw[2]
    assert (replaced["fee"], replaced["tip"]) == (200_000, 4)
    # A step, not the 30% multiplier: the quote was never what lagged.
    assert harness.manager.gas_price_percentage_multiplier == {}
    # And the clock restarts for the new tx.
    harness.broadcast_result = {"error": ALREADY_KNOWN}
    await harness.send()
    assert len(harness.sent) == 4 and harness.raw[3] == harness.raw[2]


@pytest.mark.asyncio
async def test_refused_new_tx_raises_the_multiplier_without_looping(harness):
    # The pools hold a dearer tx than the record knows about (e.g. the
    # record was lost in a restart). Each refusal adds 30% to the
    # multiplier; while that still prices under the replacement headroom
    # the retry would sign the same tx, so it stops and waits a round.
    await harness.send()
    harness.call_data = "0x5678"
    harness.broadcast_result = {"error": UNDERPRICED}
    await harness.send()
    assert harness.manager.gas_price_percentage_multiplier[BUNDLER] == 130
    assert len(harness.sent) == 2  # refused once, not re-sent identically

    harness.broadcast_result = {"error": UNDERPRICED}
    await harness.send()
    assert harness.manager.gas_price_percentage_multiplier[BUNDLER] == 160
    harness.broadcast_result = {"error": UNDERPRICED}
    await harness.send()
    # 190%: the quote (100,000 * 1.1 * 1.9) now exceeds the 2x headroom,
    # so the retry is a different, dearer tx and goes out.
    assert harness.manager.gas_price_percentage_multiplier[BUNDLER] == 190
    assert harness.sent[-1]["fee"] == quoted(100_000, 190) > 200_000
    assert harness.raw[-1] != harness.raw[-2]


@pytest.mark.asyncio
async def test_tip_stops_at_five_times_normal_over_a_long_jam(harness):
    # Quote tip 2 wei -> normal tip 3 -> ceiling 15. Force a replacement
    # every round by changing the bundle.
    for i in range(30):
        harness.call_data = "0x" + f"{i:04x}"
        await harness.send()

    tips = [tx["tip"] for tx in harness.sent]
    fees = [tx["fee"] for tx in harness.sent]
    assert tips[0] == 3
    assert max(tips) == tips[-1] == 15
    assert tips == sorted(tips)
    # The fee cap is not limited: every replacement still outbids on it.
    assert all(b * 10 > a * 11 for a, b in zip(fees, fees[1:]))


@pytest.mark.asyncio
async def test_tip_ceiling_follows_a_rising_quote(harness):
    for i in range(30):
        harness.call_data = "0x" + f"{i:04x}"
        await harness.send()
    assert harness.sent[-1]["tip"] == 15

    harness.tip = 10  # market tip rose: normal 11, ceiling 55
    harness.call_data = "0xffff"
    await harness.send()
    assert harness.sent[-1]["tip"] == 17  # one more 12.5% step, as usual


@pytest.mark.asyncio
async def test_tip_ceiling_can_be_disabled(harness):
    harness.manager.bundle_tip_cap_multiplier = 0
    for i in range(30):
        harness.call_data = "0x" + f"{i:04x}"
        await harness.send()
    assert harness.sent[-1]["tip"] > 15


@pytest.mark.asyncio
async def test_tip_ceiling_bounds_the_underpriced_multiplier(harness):
    # At 600% the multiplier alone would send ceil(2 * 1.1 * 6) = 14 wei,
    # and at higher quotes well past 5x; the ceiling holds it at 5x normal.
    harness.tip = 1_000
    harness.manager.gas_price_percentage_multiplier[BUNDLER] = 600
    await harness.send()
    assert harness.sent[0]["tip"] == bundle_cost_ceiling(1_000, 110, 5) == 5_500


# --- replacement headroom / legacy ceiling (pure) -----------------------


def test_replacement_fee_cap_gets_the_headroom():
    last = SentBundleFees(nonce=7, max_fee_per_gas=1000, max_priority_fee_per_gas=3)
    assert replacement_fees(
        last, 7, 1010, 3, min_replacement_fee=2000) == (2000, 4)
    # Headroom is for replacements only: an untouched re-send keeps its fees.
    assert replacement_fees(
        last, 7, 1000, 3, min_replacement_fee=2000) == (1000, 3)
    # And never for a first send.
    assert replacement_fees(
        None, 7, 1000, 3, min_replacement_fee=2000) == (1000, 3)


def test_legacy_ceiling_bounds_the_gas_price():
    last = SentBundleFees(nonce=7, max_fee_per_gas=5000, max_priority_fee_per_gas=None)
    assert replacement_fees(last, 7, 5100, None) == (5625, None)
    assert replacement_fees(last, 7, 5100, None, max_fee=5500) == (5500, None)
    # At the ceiling the pending price is kept, never lowered.
    assert replacement_fees(last, 7, 5100, None, max_fee=4000) == (5000, None)
    assert replacement_fees(
        last, 7, 5000, None, force_bump=True, max_fee=5000) == (5000, None)
    assert replacement_fees(None, 7, 9000, None, max_fee=5500) == (5500, None)


# --- legacy mode ---------------------------------------------------------


@pytest.mark.asyncio
async def test_legacy_gas_price_stops_at_five_times_normal(harness):
    # Legacy: the gas price is paid in full, so it gets the ceiling the
    # tip gets elsewhere, and no 2x replacement headroom.
    harness.manager.is_legacy_mode = True
    for i in range(30):
        harness.call_data = "0x" + f"{i:04x}"
        await harness.send()

    prices = [tx["fee"] for tx in harness.sent]
    assert prices[0] == quoted(100_000)
    assert prices[1] == replacement_fee_floor(prices[0])  # no 2x jump
    assert max(prices) == prices[-1] == 5 * quoted(100_000)
    assert prices == sorted(prices)


@pytest.mark.asyncio
async def test_legacy_at_the_ceiling_does_not_loop_on_refusals(harness):
    harness.manager.is_legacy_mode = True
    harness.manager.last_sent_bundle_fees[BUNDLER] = SentBundleFees(
        nonce=7, max_fee_per_gas=5 * quoted(100_000),
        max_priority_fee_per_gas=None, entrypoint=ENTRYPOINT,
    )
    harness.broadcast_result = {"error": UNDERPRICED}
    await asyncio.wait_for(harness.send(), timeout=2)

    # One send at the ceiling; the retry would be the same tx, so it stops.
    assert len(harness.sent) == 1
    assert harness.sent[0]["fee"] == 5 * quoted(100_000)


# --- EntryPoints sharing one bundler key --------------------------------


@pytest.mark.asyncio
async def test_second_entrypoint_waits_for_the_shared_nonce(harness):
    harness.manager.user_operations_to_monitor_v7 = {"a7": object()}
    harness.manager.user_operations_to_monitor_v9 = {"a9": object()}
    await harness.send()
    await harness.send_v9()
    await harness.send_v9()

    # Only v0.7's bundle went out; v0.9's did not replace it.
    assert [tx["to"] for tx in harness.sent] == [ENTRYPOINT.lower()]
    assert harness.manager._deferred_entrypoints[BUNDLER] == [ENTRYPOINT_V9]
    record = harness.manager.last_sent_bundle_fees[BUNDLER]
    assert record.entrypoint == ENTRYPOINT
    assert record.max_priority_fee_per_gas == 3  # no replacement step paid


@pytest.mark.asyncio
async def test_concurrent_sends_on_one_key_do_not_race(harness):
    # send_next_bundle gathers the per-EntryPoint sends. Both read the
    # same nonce; the lock makes the second see the first's record.
    harness.manager.user_operations_to_monitor_v7 = {"a7": object()}
    harness.manager.user_operations_to_monitor_v9 = {"a9": object()}
    await asyncio.gather(harness.send(), harness.send_v9())

    assert len(harness.sent) == 1


@pytest.mark.asyncio
async def test_held_back_entrypoint_goes_first_once_the_nonce_frees(harness):
    manager = harness.manager
    manager.user_operations_to_monitor_v7 = {"a7": object()}
    manager.user_operations_to_monitor_v9 = {"a9": object()}
    await harness.send()
    await harness.send_v9()  # held back

    sends = [(harness.mempool_v9, [], 0), (manager.local_mempool_manager_v8, [], 0),
             (harness.mempool, [], 0)]
    # Default order is v9, v8, v7 and v9 is the one waiting: unchanged.
    assert [s[0] for s in manager._order_sends_for_shared_keys(sends)] == [
        harness.mempool_v9, manager.local_mempool_manager_v8, harness.mempool]

    # Now the other way round: v9 holds the nonce, v7 was held back.
    manager._deferred_entrypoints[BUNDLER] = [ENTRYPOINT]
    assert manager._order_sends_for_shared_keys(sends)[0][0] is harness.mempool

    # v0.7's bundle landed: nonce 8 is free and v0.9 takes it at the
    # plain quote, which clears its place in the queue.
    manager._deferred_entrypoints[BUNDLER] = [ENTRYPOINT_V9]
    harness.nonce = 8
    await harness.send_v9()
    assert harness.sent[-1]["to"] == ENTRYPOINT_V9.lower()
    assert harness.fees()[-1] == (quoted(100_000), 3)
    assert manager._deferred_entrypoints[BUNDLER] == []


@pytest.mark.asyncio
async def test_orphaned_bundle_of_another_entrypoint_is_replaced(harness):
    # v0.7 gave up on its userops (monitor set empty) but its tx still
    # sits at the nonce. v0.9 must not wait forever: it replaces it.
    harness.manager.user_operations_to_monitor_v7 = {"a7": object()}
    await harness.send()
    harness.manager.user_operations_to_monitor_v7 = {}
    await harness.send_v9()

    first, second = harness.sent
    assert second["to"] == ENTRYPOINT_V9.lower()
    assert second["fee"] * 10 > first["fee"] * 11
    assert second["tip"] == 4
    assert harness.manager.last_sent_bundle_fees[BUNDLER].entrypoint == ENTRYPOINT_V9


@pytest.mark.asyncio
async def test_entrypoints_on_separate_keys_are_independent(harness):
    other_key = ("0x" + "cc" * 20, PRIVATE_KEY)
    harness.manager._secret_for_mempool = (
        lambda m: other_key if m is harness.mempool_v9 else (BUNDLER, PRIVATE_KEY))
    harness.manager.user_operations_to_monitor_v7 = {"a7": object()}
    await harness.send()
    # No shared record, so nothing holds v0.9 back (signing fails on the
    # made-up key/address pair, which is past the point under test).
    with pytest.raises(TypeError, match="from field must match"):
        await harness.send_v9()
    assert BUNDLER not in harness.manager._deferred_entrypoints


# --- multiplier reset on give-up ----------------------------------------


def make_reset_manager(monkeypatch, nonce_result):
    manager = BundlerManager.__new__(BundlerManager)
    manager.ethereum_node_urls = ["http://node"]
    manager.gas_price_percentage_multiplier = {}
    manager.last_sent_bundle_fees = {}
    calls = []

    async def rpc(_nodes, method, params=None, *_a, **_k):
        calls.append((method, params))
        if isinstance(nonce_result, Exception):
            raise nonce_result
        return {"result": nonce_result}

    monkeypatch.setattr(bm, "send_rpc_request_to_eth_client", rpc)
    return manager, calls


@pytest.mark.asyncio
async def test_give_up_resets_when_nothing_was_ever_sent(monkeypatch):
    manager, calls = make_reset_manager(monkeypatch, "0x7")
    assert await manager._should_reset_multiplier_on_give_up(BUNDLER)
    assert calls == []


@pytest.mark.asyncio
async def test_give_up_keeps_multiplier_while_nonce_is_unchanged(monkeypatch):
    manager, calls = make_reset_manager(monkeypatch, "0x7")
    manager.last_sent_bundle_fees[BUNDLER] = SentBundleFees(7, 1000, 3)
    manager.gas_price_percentage_multiplier[BUNDLER] = 190
    assert not await manager._should_reset_multiplier_on_give_up(BUNDLER)
    assert calls == [("eth_getTransactionCount", [BUNDLER, "latest"])]


@pytest.mark.asyncio
async def test_give_up_resets_once_nonce_advanced(monkeypatch):
    manager, _ = make_reset_manager(monkeypatch, "0x8")
    manager.last_sent_bundle_fees[BUNDLER] = SentBundleFees(7, 1000, 3)
    assert await manager._should_reset_multiplier_on_give_up(BUNDLER)


@pytest.mark.asyncio
async def test_give_up_keeps_multiplier_when_nonce_is_unreadable(monkeypatch):
    manager, _ = make_reset_manager(monkeypatch, ConnectionError("refused"))
    manager.last_sent_bundle_fees[BUNDLER] = SentBundleFees(7, 1000, 3)
    assert not await manager._should_reset_multiplier_on_give_up(BUNDLER)


@pytest.mark.asyncio
async def test_give_up_resets_a_multiplier_past_the_cap(monkeypatch):
    # Above 600% send_bundle no longer climbs; a nonce that never moves
    # must not pin the multiplier there.
    manager, calls = make_reset_manager(monkeypatch, "0x7")
    manager.last_sent_bundle_fees[BUNDLER] = SentBundleFees(7, 1000, 3)
    manager.gas_price_percentage_multiplier[BUNDLER] = 630
    assert await manager._should_reset_multiplier_on_give_up(BUNDLER)
    assert calls == []


# --- eth_feeHistory tip for a bundle tx that stays pending ----------------


async def pending_for_blocks(harness, blocks: int, market_tip: int):
    """First send, a re-send that starts the block count, then a
    re-send ``blocks`` blocks later with recent blocks paying
    ``market_tip``."""
    harness.fee_history = (market_tip, 100)
    await harness.send()
    await harness.send()
    harness.fee_history = (market_tip, 100 + blocks)
    await harness.send()


@pytest.mark.asyncio
async def test_first_send_bids_the_lower_of_the_two_tip_quotes(harness):
    # The OP Mainnet shape: the node suggests far more than blocks take.
    harness.tip = 1_000_000
    harness.fee_history = (1000, 100)
    await harness.send()
    # No fee-cap lift: the cap already has room for the node's tip.
    assert harness.fees() == [(quoted(100_000), quoted(1000))]


@pytest.mark.asyncio
async def test_first_send_keeps_a_node_quote_below_the_fee_history(harness):
    harness.fee_history = (1000, 100)
    await harness.send()
    assert harness.fees() == [(quoted(100_000), 3)]


@pytest.mark.asyncio
async def test_no_data_in_the_fee_history_keeps_the_node_quote(harness):
    harness.gas_price = 10_000_000  # room for the tip under the fee cap
    harness.tip = 1_000_000
    harness.manager.fee_history_tips = SimpleNamespace(get=_no_data)
    await harness.send()
    assert harness.fees()[0][1] == quoted(1_000_000)


async def _no_data():
    # Every sampled block was empty.
    return SimpleNamespace(conservative_tip=None, tip=None, latest_block=100)


@pytest.mark.asyncio
async def test_block_count_starts_at_the_first_send(harness):
    harness.fee_history = (1000, 100)
    await harness.send()
    harness.fee_history = (1000, 100 + bm.FEE_HISTORY_TIP_AFTER_BLOCKS)
    await harness.send()
    assert harness.fees()[1][1] == quoted(1000)


@pytest.mark.asyncio
async def test_pending_tx_at_the_lower_quote_moves_up_to_the_node_quote(
        harness):
    harness.tip = 500
    await pending_for_blocks(
        harness, bm.FEE_HISTORY_TIP_AFTER_BLOCKS, market_tip=400)
    assert [tip for _fee, tip in harness.fees()] == [
        quoted(400), quoted(400), quoted(500)]


@pytest.mark.asyncio
async def test_node_quote_is_not_subject_to_the_subsidy_ceiling(harness):
    # The node's quote is above the gas-price-based subsidy ceiling
    # only in a contrived setup, but it must still be reachable: it is
    # what every bundle was sent at before eth_feeHistory was used.
    harness.gas_price = 1000
    harness.tip = 5000
    await pending_for_blocks(
        harness, bm.FEE_HISTORY_TIP_AFTER_BLOCKS, market_tip=10)
    assert harness.sent[-1]["tip"] > harness.sent[0]["tip"]


@pytest.mark.asyncio
async def test_refused_lower_quote_is_retried_at_the_higher_one(harness):
    harness.gas_price = 10_000_000  # room for the tip under the fee cap
    harness.tip = 1_000_000
    harness.fee_history = (1000, 100)
    harness.broadcast_result = {"error": UNDERPRICED}
    await harness.send()
    # First try at the lower quote, refused; the retry goes straight to
    # the node's quote (times the 130% the refusal adds).
    assert harness.sent[0]["tip"] == quoted(1000)
    assert harness.sent[1]["tip"] == quoted(1_000_000, 130)


@pytest.mark.asyncio
async def test_pending_tx_keeps_the_node_tip_for_the_first_blocks(harness):
    await pending_for_blocks(
        harness, bm.FEE_HISTORY_TIP_AFTER_BLOCKS - 1, market_tip=1000)
    # Three sends of the identical tx: the node's quote is still in use.
    assert harness.fees() == [(quoted(100_000), 3)] * 3
    assert len(set(harness.raw)) == 1


@pytest.mark.asyncio
async def test_pending_tx_switches_to_the_fee_history_tip(harness):
    await pending_for_blocks(
        harness, bm.FEE_HISTORY_TIP_AFTER_BLOCKS, market_tip=1000)
    lift = quoted(1000) - 3
    assert harness.fees()[:2] == [(quoted(100_000), 3)] * 2
    # One replacement straight to the market tip, not 12.5% steps, with
    # the fee cap (twice the gas price for a replacement) lifted by the
    # same amount so the tip fits under it.
    assert harness.fees()[2] == (200_000 + lift, quoted(1000))


@pytest.mark.asyncio
async def test_fee_history_tip_is_not_held_by_the_node_quote_ceiling(harness):
    # 5x the node's normal tip is 15 wei; the market tip is far above.
    await pending_for_blocks(
        harness, bm.FEE_HISTORY_TIP_AFTER_BLOCKS, market_tip=50_000)
    assert harness.fees()[2][1] == quoted(50_000)


@pytest.mark.asyncio
async def test_unavailable_fee_history_changes_nothing(harness):
    await harness.send()
    await harness.send()
    await harness.send()
    assert len(set(harness.raw)) == 1


@pytest.mark.asyncio
async def test_bundler_subsidy_of_the_market_tip_is_bounded(harness):
    # The userop pays a 2 wei tip and recent blocks paid 1 gwei: the
    # bundler covers the difference only up to the node's gas price.
    await pending_for_blocks(
        harness, bm.FEE_HISTORY_TIP_AFTER_BLOCKS, market_tip=10**9)
    assert harness.fees()[2][1] == quoted(100_000)


@pytest.mark.asyncio
async def test_market_tip_the_user_operations_pay_is_not_bounded(harness):
    harness.ops[0].max_priority_fee_per_gas = 2 * 10**9
    await pending_for_blocks(
        harness, bm.FEE_HISTORY_TIP_AFTER_BLOCKS, market_tip=10**9)
    assert harness.fees()[2][1] == quoted(10**9)


@pytest.mark.asyncio
async def test_block_count_survives_a_replacement_at_the_same_nonce(harness):
    harness.fee_history = (1000, 100)
    await harness.send()
    await harness.send()            # block count starts at 100
    harness.gas_price = 150_000     # quote moved: a replacement is signed
    await harness.send()
    harness.fee_history = (1000, 100 + bm.FEE_HISTORY_TIP_AFTER_BLOCKS)
    await harness.send()
    assert harness.fees()[-1][1] == quoted(1000)


@pytest.mark.asyncio
async def test_block_count_restarts_at_a_new_nonce(harness):
    await pending_for_blocks(
        harness, bm.FEE_HISTORY_TIP_AFTER_BLOCKS, market_tip=1000)
    harness.nonce = 8
    await harness.send()
    assert harness.fees()[-1] == (quoted(100_000), 3)


@pytest.mark.asyncio
async def test_block_count_starts_at_the_head_read_at_send_time(harness):
    # The cached eth_feeHistory sample is 5 blocks behind when the tx
    # is first sent. Counting from it would see 6 blocks pending one
    # block later and move to the higher quote at once.
    harness.fee_history = (1000, 95)
    harness.chain_head = 100
    await harness.send()
    harness.fee_history = (1000, 101)
    await harness.send()
    assert len(set(harness.raw)) == 1
    harness.fee_history = (1000, 100 + bm.FEE_HISTORY_TIP_AFTER_BLOCKS)
    await harness.send()
    assert harness.fees()[-1][1] == quoted(1000)


@pytest.mark.asyncio
async def test_failed_head_read_starts_the_count_at_the_next_send(harness):
    harness.fee_history = (1000, 100)
    harness.chain_head = None
    await harness.send()
    harness.fee_history = (1000, 110)
    harness.chain_head = 110        # the read works again: count from here
    await harness.send()
    assert len(set(harness.raw)) == 1
    harness.fee_history = (1000, 110 + bm.FEE_HISTORY_TIP_AFTER_BLOCKS)
    await harness.send()
    assert harness.fees()[-1][1] == quoted(1000)


@pytest.mark.asyncio
async def test_first_send_without_a_second_quote_reads_no_chain_head(harness):
    async def must_not_be_called():
        raise AssertionError("eth_blockNumber read with nothing to count")
    harness.manager._read_chain_head = must_not_be_called
    await harness.send()
    await harness.send()
    assert harness.fees() == [(quoted(100_000), 3)] * 2


@pytest.mark.asyncio
async def test_user_operation_tip_is_what_its_fee_cap_leaves_above_base_fee(
        harness):
    # maxPriorityFeePerGas equal to a maxFeePerGas that barely clears
    # the base fee (gas price 100,000 less the node's 2 wei tip): the
    # userop funds a 10 wei tip, not 100,008, so the 1 gwei market tip
    # is held to the subsidy ceiling.
    harness.ops[0].max_fee_per_gas = 99_998 + 10
    harness.ops[0].max_priority_fee_per_gas = 99_998 + 10
    await pending_for_blocks(
        harness, bm.FEE_HISTORY_TIP_AFTER_BLOCKS, market_tip=10**9)
    assert harness.fees()[2][1] == quoted(100_000)


@pytest.mark.asyncio
async def test_lowest_funded_tip_in_the_bundle_decides(harness):
    harness.ops[0].max_priority_fee_per_gas = 2 * 10**9
    harness.ops.append(SimpleNamespace(
        user_operation_hash="0x" + "a8" * 32,
        max_fee_per_gas=10**12,
        max_priority_fee_per_gas=5,
        sender_address="0x" + "cc" * 20,
        factory_address_lowercase=None,
        paymaster_address_lowercase=None,
    ))
    await pending_for_blocks(
        harness, bm.FEE_HISTORY_TIP_AFTER_BLOCKS, market_tip=10**9)
    assert harness.fees()[2][1] == quoted(100_000)
