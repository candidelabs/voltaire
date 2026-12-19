import asyncio
import copy
from collections import OrderedDict, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import logging
import math
import time
from typing import cast

from eth_account import Account
from eth_abi import encode
from eth_utils import keccak

from voltaire_bundler.cli_manager import ConditionalRpc
from voltaire_bundler.gas import calldata_floor, eip8037
from voltaire_bundler.gas.fee_history_tip import FeeHistoryTipCache
from voltaire_bundler.gas.gas_price_cache import \
    GasPriceCache, GasPriceSnapshot, GasPriceUnavailableError
from voltaire_bundler.user_operation.models import \
    FailedOp, FailedOpWithRevert
from voltaire_bundler.bundle.exceptions import ExecutionException, ValidationException
from voltaire_bundler.mempool.mempool_manager_v6 import LocalMempoolManagerV6
from voltaire_bundler.mempool.mempool_manager_v7 import LocalMempoolManagerV7
from voltaire_bundler.mempool.mempool_manager_v8 import LocalMempoolManagerV8
from voltaire_bundler.mempool.mempool_manager_v9 import LocalMempoolManagerV9
from voltaire_bundler.custom_types import Address
from voltaire_bundler.user_operation.user_operation_handler import \
        UserOperationHandler, decode_failed_op_event, \
        decode_failed_op_with_revert_event, get_deposit_info, \
        get_transaction_by_hash, get_user_operation_logs_for_block_range, \
        get_user_operation_logs_for_many_hashes
from voltaire_bundler.user_operation.user_operation_v6 import UserOperationV6
from voltaire_bundler.user_operation.user_operation_v7v8v9 import UserOperationV7V8V9

from voltaire_bundler.utils.eip7702 import create_and_sign_eip7702_raw_transaction
from voltaire_bundler.utils.eth_client_utils import \
    encode_handleops_calldata_v6, encode_handleops_calldata_v7v8v9, \
    is_retryable_rpc_error, send_rpc_request_once, \
    send_rpc_request_to_eth_client, send_rpc_request_to_eth_client_no_retry
from voltaire_bundler.utils.load_bytecode import load_bytecode

from ..mempool.reputation_manager import ReputationManager

# Per-userop floor on "old enough to be worth checking for inclusion".
# Below this age the userop almost certainly hasn't been mined yet, so
# the coalesced eth_getLogs would return no useful new data. Applied
# per EP: a monitor set with no userop past this age skips its sweep
# this tick. Short-circuits on the first match, so even a large monitor
# set with a few stale entries returns immediately.
MIN_INCLUSION_CHECK_AGE_S = 2.0

# Upper bound on what the min-block proxy of the pre-send eth_call uses
# besides copying the calldata: its block number check (a call to ArbSys on
# Arbitrum) and the cold call to the EntryPoint.
PRE_CHECK_PROXY_GAS = 10_000

# Tx-pool rejections that mean "this node already holds a tx at this
# nonce and the one we just sent does not displace it". Seen from a
# single node they are ambiguous: either the earlier bundle really is
# stuck underpriced, or the node simply still has it queued. The fan-out
# broadcast resolves that ambiguity (see broadcast_raw_transaction); the
# fee-bump branch in send_bundle only fires when no node took the tx
# fresh. Shared so both sites agree on what "stuck" means.
TX_POOL_STUCK_MESSAGES = (
    "already known",  # Geth
    "transaction underpriced",  # Geth
    "replacement transaction underpriced",  # Geth
    "AlreadyKnown",  # nethermind
    "ReplacementNotAllowed",  # nethermind
    "could not replace existing tx",  # erigon
)

# Per-node wall-clock cap on one eth_sendRawTransaction in the fan-out.
# The broadcast returns as soon as any node accepts the tx, so this only
# bounds the wait when NO node has accepted yet and one is hanging; a
# node that doesn't answer in this window is treated as unreachable for
# this round only.
BROADCAST_NODE_TIMEOUT_S = 10.0


# Minimum step between two different bundle txs at the same bundler nonce,
# in permille. Geth, Erigon, Nethermind and Besu ask for a 10% bump on the
# fee cap AND on the tip before a pool lets one tx displace another, and
# some clients (reth) want strictly more than 10%. 12.5% clears all of
# them and matches the largest move the EIP-1559 base fee makes per block.
REPLACEMENT_FEE_BUMP_PERMILLE = 1125

# Fee cap of a REPLACEMENT bundle tx, as a percentage of the node's
# current gas price: at least this, whatever the usual multipliers give.
# A replacement is only signed once the pending tx has fallen behind
# (or been refused), i.e. while fees are moving, and every replacement
# costs a tip step. Twice the market survives ~6 consecutive full blocks
# (1.125**6 = 2.03), so one replacement usually settles it and the tip
# stops climbing. The fee cap is only a limit — base fee plus tip is
# what is paid — so the headroom itself is free. Not used in legacy
# mode, where the "cap" is the gas price actually paid.
REPLACEMENT_FEE_CAP_HEADROOM_PERCENT = 200

# How long the identical bundle tx may sit in the pools, answered
# "already known" on every re-send, before the bundler forces a
# replacement step. An identical re-send only happens while the pending
# tx is priced at or above the current quote, so "already known" is not
# evidence of underpricing — on a 12 s chain the tx is normally just
# waiting for the next block, and bumping there is pure overpayment.
# Past this window something else is wrong (a stale quote, a tip too
# low for full blocks), and one replacement step is worth its cost.
STUCK_REBROADCAST_PATIENCE_S = 30.0

# Two tip quotes exist for a bundle tx: the node's
# eth_maxPriorityFeePerGas and the conservative tip recent blocks paid
# (eth_feeHistory, see gas/fee_history_tip.py). Neither is reliably the
# lower one. The bundle tx is first sent at the LOWER of the two, which
# is also all a submitted userop has to cover, and moves to the HIGHER
# of the two once it has stayed pending this many blocks. The lower one
# goes first because, when it lands, the bundler keeps the difference
# to what the userops pay. Counted in blocks, not send attempts or
# seconds, so it means the same on a 12 s chain and a 2 s one.
FEE_HISTORY_TIP_AFTER_BLOCKS = 2

# Ceiling on the eth_feeHistory tip the bundler pays out of its own
# pocket, as a percentage of the node's gas price. A userop refunds the
# bundler only up to its own maxPriorityFeePerGas, so a bundle of
# low-tip userops sent at the market tip costs the bundler the
# difference. That is accepted, because the alternative is a bundle tx
# that lands after its userops expired and reverts at full cost, but
# only up to this bound: during a tip spike the bundler does not pay
# more in tips than it pays in base fee unless the userops cover it.
FEE_HISTORY_TIP_SUBSIDY_PERCENT = 100

# Deadline for the eth_blockNumber read that starts a bundle tx's
# pending-block count. The read is best effort: without it the count
# starts at the next send that gets one.
CHAIN_HEAD_READ_TIMEOUT_S = 3.0

# Once the only answers to a fan-out are repeat accepts (see
# broadcast_raw_transaction), how long to keep waiting for the slower
# nodes before returning. A repeat accept decides nothing by itself, but
# waiting out a hanging node's full BROADCAST_NODE_TIMEOUT_S every round
# would stall the bundle loop.
REPEAT_ACCEPT_GRACE_S = 1.0

# How many distinct signed bundle txs broadcast_raw_transaction remembers
# "node N already accepted this" for. Only the last few txs per bundler
# EOA are ever re-sent, so a small bound is plenty; it just stops the map
# growing for the life of the process.
ACCEPTED_BROADCASTS_MAX_ENTRIES = 256

# Synthesized error handed to send_bundle when the only nodes that
# "accepted" a tx are ones that had already accepted that exact tx on an
# earlier round. Worded as Geth's ErrAlreadyKnown so it lands in the
# stuck / fee-bump branch like any other "the pool already has this".
REPEAT_ACCEPT_ERROR = {
    "code": -32000,
    "message": "already known (re-accepted by a node that took it before)",
}


def replacement_fee_floor(previous_fee: int) -> int:
    """Lowest fee that every client's tx pool accepts as a replacement
    for a tx that paid ``previous_fee``: 12.5% more, rounded up, and at
    least 1 wei more. The +1 matters at single-digit-wei tips (Sepolia
    quotes 2-3 wei), where a percentage bump alone rounds to nothing."""
    return max(
        (previous_fee * REPLACEMENT_FEE_BUMP_PERMILLE + 999) // 1000,
        previous_fee + 1,
    )


@dataclass
class SentBundleFees:
    """Fees of the last bundle tx a bundler EOA got into a pool, and the
    nonce it used. While the EOA's nonce is unchanged, every further send
    is a replacement of that tx and is priced off these values instead of
    off the node's current quote alone (see ``replacement_fees``)."""
    nonce: int
    max_fee_per_gas: int
    # None in legacy mode and on HyperEVM, where no tip is set.
    max_priority_fee_per_gas: int | None
    # Ids (see ``_raw_tx_id``) of every tx broadcast at this nonce with
    # exactly these fees. Membership means "this is the tx already in
    # the pools", i.e. the send is a plain re-broadcast and not a
    # replacement.
    tx_ids: set[str] = field(default_factory=set)
    # EntryPoint the tx was sent to. EntryPoints configured with the
    # same bundler key share the nonce, so this says whose bundle holds
    # it (see BundlerManager._nonce_held_by_other_entrypoint).
    entrypoint: str | None = None
    # time.monotonic() when a tx with these fees was first accepted;
    # drives STUCK_REBROADCAST_PATIENCE_S.
    sent_at: float = field(default_factory=time.monotonic)
    # Chain head when the first tx at this nonce was sent, read from
    # the node at that moment (or at the first later send, if that read
    # failed); None until known. Carried over to the records of later
    # replacements at the same nonce, so it measures how long the nonce
    # has been stuck, not the latest tx. Drives
    # FEE_HISTORY_TIP_AFTER_BLOCKS.
    pending_since_block: int | None = None


def _raw_tx_id(raw_transaction: str) -> str:
    """Stable local id for a signed tx. Not the chain's tx hash — only
    used to recognise "this exact signed tx was sent before", which works
    because signing is deterministic (RFC 6979)."""
    return hashlib.sha256(raw_transaction.lower().encode()).hexdigest()


def _raw_tx_hash(raw_transaction: str) -> str:
    """The chain's transaction hash of a signed raw tx."""
    return "0x" + keccak(bytes.fromhex(raw_transaction[2:])).hex()


def replacement_fees(
    last: SentBundleFees | None,
    nonce: int,
    max_fee_per_gas: int,
    max_priority_fee_per_gas: int | None,
    force_bump: bool = False,
    max_tip: int | None = None,
    min_replacement_fee: int | None = None,
    max_fee: int | None = None,
) -> tuple[int, int | None]:
    """Fees to sign a bundle tx with, given the freshly quoted fees and
    the last tx sent from the same EOA.

    - no earlier tx at this nonce: the fresh quote, unchanged.
    - the quote does not exceed what is already pending: the pending
      fees again. Never go below them: a lower-priced tx at the same
      nonce is rejected by every pool, and signing the same fees over the
      same bundle reproduces the pending tx byte for byte.
    - the quote exceeds the pending fees on either component, or
      ``force_bump`` is set (the bundle itself changed, so the tx is a
      new one whatever the quote says): raise BOTH the fee cap and the
      tip to at least ``replacement_fee_floor`` of the pending values, so
      the tx is a valid replacement on every node. The fee cap is also
      raised to ``min_replacement_fee`` when given (see
      REPLACEMENT_FEE_CAP_HEADROOM_PERCENT).

    Two ceilings are applied last, in every case, and bound what a long
    run of replacements can cost (see ``bundle_cost_ceiling``):

    - ``max_tip`` on the tip. The tip is paid in full, unlike fee-cap
      headroom.
    - ``max_fee`` on the fee cap. Only passed in legacy mode, where the
      "fee cap" is the gas price actually paid.

    Neither ever pushes a value below the pending tx's — a lower one is
    refused by every pool. So at a ceiling a replacement carries the
    pending value unchanged: pools that require a bump on it refuse the
    tx, and the bundle waits for the pending tx or for the quote to rise.
    """
    tip = max_priority_fee_per_gas
    if last is None or last.nonce != nonce:
        fee = max_fee_per_gas
        if max_fee is not None:
            fee = min(fee, max_fee)
        if tip is not None and max_tip is not None:
            tip = min(tip, max_tip)
        return fee, tip

    # Fold the "never below pending" rule into each ceiling once, so
    # every min() below respects it.
    if max_fee is not None:
        max_fee = max(max_fee, last.max_fee_per_gas)
    has_tip = tip is not None and last.max_priority_fee_per_gas is not None
    if tip is not None and max_tip is not None:
        if last.max_priority_fee_per_gas is not None:
            max_tip = max(max_tip, last.max_priority_fee_per_gas)
        tip = min(tip, max_tip)

    fee = max(max_fee_per_gas, last.max_fee_per_gas)
    if max_fee is not None:
        fee = min(fee, max_fee)
    if has_tip:
        tip = max(tip, last.max_priority_fee_per_gas)

    unchanged = (
        fee == last.max_fee_per_gas and tip == last.max_priority_fee_per_gas
    )
    if unchanged and not force_bump:
        return fee, tip

    fee = max(fee, replacement_fee_floor(last.max_fee_per_gas))
    if min_replacement_fee is not None:
        fee = max(fee, min_replacement_fee)
    if max_fee is not None:
        fee = min(fee, max_fee)
    if has_tip:
        tip = max(tip, replacement_fee_floor(last.max_priority_fee_per_gas))
        if max_tip is not None:
            tip = min(tip, max_tip)
    return fee, tip


def bundle_cost_ceiling(
    quoted: int,
    percentage_multiplier: int,
    cap_multiplier: int,
) -> int | None:
    """Ceiling for the part of a bundle tx's price that is actually
    paid: ``cap_multiplier`` times what the bundler sends at normal
    price, i.e. the node's quote times the operator's percentage
    multiplier, before any underpriced-replacement climb. None when
    ``cap_multiplier`` is 0 (ceiling disabled).

    Used for maxPriorityFeePerGas (quote = eth_maxPriorityFeePerGas,
    multiplier = --max_priority_fee_per_gas_percentage_multiplier) and,
    in legacy mode, for gasPrice (quote = eth_gasPrice, multiplier =
    --max_fee_per_gas_percentage_multiplier).

    Measured against the current quote on purpose: if the market itself
    rises the ceiling rises with it, so it limits what the bundler adds
    on top of the market, not its ability to follow it.
    """
    if cap_multiplier <= 0:
        return None
    normal = max(1, math.ceil(quoted * (percentage_multiplier / 100)))
    return normal * cap_multiplier


def _is_tx_pool_stuck_error(error: object) -> bool:
    """True when a JSON-RPC error object is one of TX_POOL_STUCK_MESSAGES."""
    if not isinstance(error, dict):
        return False
    message = error.get("message")
    if not isinstance(message, str):
        return False
    return any(needle in message for needle in TX_POOL_STUCK_MESSAGES)


def _classify_send_raw_tx_response(
    response: object, node_index: int
) -> tuple[str, object]:
    """Bucket one node's eth_sendRawTransaction answer for the fan-out.

    Returns ``(kind, payload)`` where kind is one of:
    - "accepted": payload is the tx hash
    - "stuck": a TX_POOL_STUCK_MESSAGES error (node already holds a tx at
      this nonce); payload is the error object
    - "permanent": any other non-retryable rejection (invalid sender,
      oversized data, ...); payload is the error object
    - "retryable": a transient RPC error per is_retryable_rpc_error (rate
      limit, upstream outage, ...); payload is the error object
    - "unreachable": transport failure, timeout or malformed body; payload
      is whatever came back (an exception or a bare dict)
    ``node_index`` is 0-based, as is_retryable_rpc_error expects.
    """
    if isinstance(response, dict) and isinstance(response.get("result"), str):
        return "accepted", response["result"]
    if isinstance(response, dict) and isinstance(response.get("error"), dict):
        error = response["error"]
        if _is_tx_pool_stuck_error(error):
            return "stuck", error
        if is_retryable_rpc_error(error, node_index):
            return "retryable", error
        return "permanent", error
    return "unreachable", response


async def _warm_inclusion_caches(
    ethereum_node_urls: list[str],
    user_operation_handler: UserOperationHandler,
    transaction_hash: str,
) -> None:
    """Fire-and-forget warmup of ``transactions_cache`` and
    ``transaction_receipts_cache`` once the monitor sees a userop's log
    on-chain. By the time a client polls ``eth_getUserOperationByHash``
    or ``eth_getUserOperationReceipt`` for this userop, both caches are
    already warm, so the RPC handler avoids the eth_getTransactionByHash
    and eth_getTransactionReceipt round trips against a live node.

    Errors are logged and swallowed — nothing here is load-bearing; if
    the warmup fails the caches fill lazily on the first client query."""
    try:
        await asyncio.gather(
            get_transaction_by_hash(ethereum_node_urls, transaction_hash),
            user_operation_handler.get_transaction_receipt(transaction_hash),
        )
    except Exception:
        logging.exception(
            "cache warmup after inclusion failed for tx %s",
            transaction_hash,
        )


class BundlerManager:
    ethereum_node_urls: list[str]
    bundle_node_urls: list[str]
    # (address, private_key) per entrypoint label ("v6", "v7", "v8", "v9").
    # Operators may set one EOA for all four (the default) or a distinct EOA
    # per entrypoint via comma-separated --bundler_secret.
    bundler_secrets_per_ep: dict[str, tuple[Address, str]]
    local_mempool_manager_v6: LocalMempoolManagerV6 | None
    local_mempool_manager_v7: LocalMempoolManagerV7
    local_mempool_manager_v8: LocalMempoolManagerV8
    local_mempool_manager_v9: LocalMempoolManagerV9
    reputation_manager: ReputationManager
    chain_id: int
    is_legacy_mode: bool
    conditional_rpc: ConditionalRpc | None
    flashbots_protect_node_urls: list[str] | None
    max_fee_per_gas_percentage_multiplier: int
    max_priority_fee_per_gas_percentage_multiplier: int
    bundles_to_send_v6: list[dict[str, UserOperationV6]] | None
    bundles_to_send_v7: list[dict[str, UserOperationV7V8V9]]
    bundles_to_send_v8: list[dict[str, UserOperationV7V8V9]]
    bundles_to_send_v9: list[dict[str, UserOperationV7V8V9]]
    user_operations_to_monitor_v6: dict[str, UserOperationV6]
    user_operations_to_monitor_v7: dict[str, UserOperationV7V8V9]
    user_operations_to_monitor_v8: dict[str, UserOperationV7V8V9]
    user_operations_to_monitor_v9: dict[str, UserOperationV7V8V9]
    user_operations_to_ban: dict[
        str, tuple[UserOperationV6 | UserOperationV7V8V9, str, Address]]
    # Scoped per bundler EOA, not per EP label: two EPs configured with the
    # same bundler_secret share a nonce space and therefore share the
    # underpriced-replacement climb; two EPs on distinct EOAs must not have
    # one's inclusion reset the other's in-flight multiplier.
    gas_price_percentage_multiplier: dict[Address, int]
    bundle_gas_estimation_multiplier: float
    entrypoint_v9_reentrant: str
    gas_price_cache: GasPriceCache
    fee_history_tips: FeeHistoryTipCache

    def __init__(
        self,
        local_mempool_manager_v6: LocalMempoolManagerV6 | None,
        local_mempool_manager_v7: LocalMempoolManagerV7,
        local_mempool_manager_v8: LocalMempoolManagerV8,
        local_mempool_manager_v9: LocalMempoolManagerV9,
        ethereum_node_urls: list[str],
        ethereum_node_eth_get_logs_urls: list[str],
        bundle_node_urls: list[str],
        bundler_secrets_per_ep: dict[str, tuple[Address, str]],
        chain_id: int,
        is_legacy_mode: bool,
        conditional_rpc: ConditionalRpc | None,
        flashbots_protect_node_urls: list[str] | None,
        max_fee_per_gas_percentage_multiplier: int,
        max_priority_fee_per_gas_percentage_multiplier: int,
        bundle_gas_estimation_multiplier: float,
        gas_price_cache: GasPriceCache,
        bundle_tip_cap_multiplier: int = 5,
    ):
        self.local_mempool_manager_v6 = local_mempool_manager_v6
        self.local_mempool_manager_v7 = local_mempool_manager_v7
        self.local_mempool_manager_v8 = local_mempool_manager_v8
        self.local_mempool_manager_v9 = local_mempool_manager_v9
        self.ethereum_node_urls = ethereum_node_urls
        self.ethereum_node_eth_get_logs_urls = ethereum_node_eth_get_logs_urls
        self.bundle_node_urls = bundle_node_urls
        self.bundler_secrets_per_ep = bundler_secrets_per_ep
        self.chain_id = chain_id
        self.is_legacy_mode = is_legacy_mode
        self.conditional_rpc = conditional_rpc
        self.flashbots_protect_node_urls = flashbots_protect_node_urls
        self.max_fee_per_gas_percentage_multiplier = (
            max_fee_per_gas_percentage_multiplier
        )
        self.max_priority_fee_per_gas_percentage_multiplier = (
            max_priority_fee_per_gas_percentage_multiplier
        )
        self.bundles_to_send_v9 = []
        self.bundles_to_send_v8 = []
        self.bundles_to_send_v7 = []
        # Strong references to fire-and-forget inclusion-cache warmup
        # tasks; the event loop holds tasks weakly, so without this a
        # warmup could be garbage-collected mid-flight (and, being
        # deduped via seen_warmup_tx_hashes, never retried).
        self._warmup_tasks: set[asyncio.Task] = set()
        # Same for bundle-tx fan-out sends still in flight after another
        # node already accepted the tx: they keep running so every node
        # gets its attempt, and their late answers are logged on completion.
        self._broadcast_tasks: set[asyncio.Task] = set()
        if self.local_mempool_manager_v6 is None:
            self.bundles_to_send_v6 = None
        else:
            self.bundles_to_send_v6 = []

        self.user_operations_to_monitor_v9 = {}
        self.user_operations_to_monitor_v8 = {}
        self.user_operations_to_monitor_v7 = {}
        self.user_operations_to_monitor_v6 = {}

        # Keyed by bundler EOA. Entries are added the first time an EOA's
        # multiplier is bumped; before that, reads fall back to 100 via
        # dict.get(addr, 100).
        self.gas_price_percentage_multiplier = {}
        # Keyed by bundler EOA: fees and nonce of the last bundle tx that
        # reached a pool. Outlives the userops it carried on purpose — a
        # later bundle at the same nonce still has to outbid it.
        self.last_sent_bundle_fees: dict[Address, SentBundleFees] = {}
        # One send at a time per bundler EOA. EntryPoints configured
        # with the same key share its nonce and its fee record; their
        # bundles are sent concurrently, and without this both would
        # read the record before either wrote it.
        self._send_locks: dict[Address, asyncio.Lock] = {}
        # Per bundler EOA: EntryPoints whose bundle was held back because
        # another EntryPoint's bundle held the nonce, oldest first. They
        # go first on the next round (see send_next_bundle).
        self._deferred_entrypoints: dict[Address, list[str]] = {}
        # sha256(raw tx) -> indexes of the bundle nodes that accepted it.
        # Lets the fan-out tell a first accept from a repeat one (see
        # broadcast_raw_transaction). Bounded, oldest entry evicted first.
        self._accepted_broadcasts: OrderedDict[str, set[int]] = OrderedDict()
        self.user_operations_to_ban = {}
        self.bundle_gas_estimation_multiplier = bundle_gas_estimation_multiplier
        self.entrypoint_v9_reentrant = load_bytecode("EntryPointV9Reentrant.json")
        self.gas_price_cache = gas_price_cache
        # Tips recent blocks actually paid (eth_feeHistory), fetched on
        # demand. Owned by the gas-price cache, so the userop fee check
        # and voltaire_feesPerGas share the same cached sample.
        self.fee_history_tips = gas_price_cache.fee_history_tips
        # Ceiling on a bundle tx's tip, as a multiple of the tip sent at
        # normal price; 0 = no ceiling. See bundle_tip_cap.
        self.bundle_tip_cap_multiplier = bundle_tip_cap_multiplier

    def _order_sends_for_shared_keys(self, sends: list[tuple]) -> list[tuple]:
        """Put EntryPoints whose bundle was held back on an earlier round
        (see _nonce_held_by_other_entrypoint) ahead of the others, oldest
        hold-back first. Sends on one bundler key run one at a time in
        this order, so without it the first EntryPoint in the default
        order would take a shared nonce every time it has userops and
        starve the rest. EntryPoints on their own key are unaffected."""
        def turn(send: tuple) -> int:
            mempool_manager = send[0]
            bundler_address = self._secret_for_mempool(mempool_manager)[0]
            deferred = self._deferred_entrypoints.get(bundler_address, [])
            if mempool_manager.entrypoint in deferred:
                return deferred.index(mempool_manager.entrypoint)
            return len(deferred)
        return sorted(sends, key=turn)  # stable: default order otherwise

    async def send_next_bundle(self) -> None:
        await self.update_send_queue_and_monitor_queue()

        if len(self.bundles_to_send_v9) > 0:
            user_operations_to_send_v9 = self.bundles_to_send_v9.pop(0)
        else:
            user_operations_to_send_v9 = {}
        if len(self.bundles_to_send_v8) > 0:
            user_operations_to_send_v8 = self.bundles_to_send_v8.pop(0)
        else:
            user_operations_to_send_v8 = {}
        if len(self.bundles_to_send_v7) > 0:
            user_operations_to_send_v7 = self.bundles_to_send_v7.pop(0)
        else:
            user_operations_to_send_v7 = {}

        highest_verified_at_block_v9 = sorted(map(
            lambda userop: int(userop.validated_at_block_hex, 16)
            if userop.validated_at_block_hex is not None else 0,
            user_operations_to_send_v9.values()
        ))[-1] if user_operations_to_send_v9.values() else 0
        highest_verified_at_block_v8 = sorted(map(
            lambda userop: int(userop.validated_at_block_hex, 16)
            if userop.validated_at_block_hex is not None else 0,
            user_operations_to_send_v8.values()
        ))[-1] if user_operations_to_send_v8.values() else 0
        highest_verified_at_block_v7 = sorted(map(
            lambda userop: int(userop.validated_at_block_hex, 16)
            if userop.validated_at_block_hex is not None else 0,
            user_operations_to_send_v7.values()
        ))[-1] if user_operations_to_send_v7.values() else 0

        # (mempool manager, userops, highest verified block) per EP, in
        # the default send order; ordered for real just before sending.
        sends: list[tuple] = [
            (
                self.local_mempool_manager_v9,
                list(user_operations_to_send_v9.values()),
                highest_verified_at_block_v9,
            ),
            (
                self.local_mempool_manager_v8,
                list(user_operations_to_send_v8.values()),
                highest_verified_at_block_v8,
            ),
            (
                self.local_mempool_manager_v7,
                list(user_operations_to_send_v7.values()),
                highest_verified_at_block_v7,
            ),
        ]
        if self.bundles_to_send_v6 is not None:
            assert self.local_mempool_manager_v6 is not None
            if len(self.bundles_to_send_v6) > 0:
                user_operations_to_send_v6 = self.bundles_to_send_v6.pop(0)
            else:
                user_operations_to_send_v6 = {}
            highest_verified_at_block_v6 = sorted(map(
                lambda userop: int(userop.validated_at_block_hex, 16)
                if userop.validated_at_block_hex is not None else 0,
                user_operations_to_send_v6.values()
            ))[-1] if user_operations_to_send_v6.values() else 0

            sends.append(
                (
                    self.local_mempool_manager_v6,
                    list(user_operations_to_send_v6.values()),
                    highest_verified_at_block_v6,
                )
            )
        await asyncio.gather(*(
            self.send_bundle(user_operations, mempool_manager, highest_block)
            for mempool_manager, user_operations, highest_block
            in self._order_sends_for_shared_keys(sends)
        ))

        useroperation_banning_ops = []
        for user_operation, reason, entrypoint in self.user_operations_to_ban.values():
            useroperation_banning_ops.append(
                self.handle_useroperation_banning(user_operation, reason, entrypoint)
            )
        self.user_operations_to_ban = {}
        await asyncio.gather(*useroperation_banning_ops)

    @staticmethod
    def _monitor_set_has_op_past_age(
        monitor_set: dict,
        now: datetime,
        min_age_s: float = MIN_INCLUSION_CHECK_AGE_S,
    ) -> bool:
        """True if any userop in the monitor set has been waiting long
        enough to be worth checking for inclusion. Returns False when the
        set is empty or every userop is too young — skips the upstream
        eth_getLogs RPC entirely on that branch.

        Entries with last_add_to_mempool_date=None are skipped (not
        treated as "old enough"): they're in an inconsistent state and
        the sweep body would skip them anyway via the matching guard,
        so triggering a full sweep on their account would be wasted RPC.
        The mismatched-state op will be handled the next time something
        repairs the timestamp (typically a re-add via the mempool)."""
        for op in monitor_set.values():
            last_add = op.last_add_to_mempool_date
            if last_add is None:
                continue
            if (now - last_add).total_seconds() >= min_age_s:
                return True
        return False

    async def update_send_queue_and_monitor_queue(self) -> None:
        # The bundle-build tasks (get_user_operations_to_bundle for each
        # EP version) ALWAYS run on every tick — they're the user-facing
        # latency path. The monitor sweep tasks (inclusion check via
        # coalesced eth_getLogs + stale-userop re-add) are gated PER EP
        # by per-userop age: if no userop in that EP's monitor set is
        # past MIN_INCLUSION_CHECK_AGE_S, skip the sweep this tick — the
        # logs scan would return nothing useful and the re-add path is
        # gated by its own 5s threshold anyway. Effect: busy mempools
        # sweep often, quiet ones don't; sub-second bundle_interval
        # doesn't translate to one eth_getLogs per tick.
        bundle_tasks = [
            self.local_mempool_manager_v9.get_user_operations_to_bundle(
                self.conditional_rpc is not None
            ),
            self.local_mempool_manager_v8.get_user_operations_to_bundle(
                self.conditional_rpc is not None
            ),
            self.local_mempool_manager_v7.get_user_operations_to_bundle(
                self.conditional_rpc is not None
            ),
        ]
        if self.local_mempool_manager_v6 is not None:
            bundle_tasks.append(
                self.local_mempool_manager_v6.get_user_operations_to_bundle(
                    self.conditional_rpc is not None
                )
            )

        sweep_tasks: list = []
        now = datetime.now()
        if self._monitor_set_has_op_past_age(
            self.user_operations_to_monitor_v9, now
        ):
            sweep_tasks.append(
                self.remove_included_and_readd_to_mempool_userops_monitoring(
                    self.user_operations_to_monitor_v9,
                    self.local_mempool_manager_v9.entrypoint,
                    self.local_mempool_manager_v9
                )
            )
        if self._monitor_set_has_op_past_age(
            self.user_operations_to_monitor_v8, now
        ):
            sweep_tasks.append(
                self.remove_included_and_readd_to_mempool_userops_monitoring(
                    self.user_operations_to_monitor_v8,
                    self.local_mempool_manager_v8.entrypoint,
                    self.local_mempool_manager_v8
                )
            )
        if self._monitor_set_has_op_past_age(
            self.user_operations_to_monitor_v7, now
        ):
            sweep_tasks.append(
                self.remove_included_and_readd_to_mempool_userops_monitoring(
                    self.user_operations_to_monitor_v7,
                    self.local_mempool_manager_v7.entrypoint,
                    self.local_mempool_manager_v7
                )
            )
        if (
            self.local_mempool_manager_v6 is not None
            and self._monitor_set_has_op_past_age(
                self.user_operations_to_monitor_v6, now
            )
        ):
            sweep_tasks.append(
                self.remove_included_and_readd_to_mempool_userops_monitoring(
                    self.user_operations_to_monitor_v6,
                    self.local_mempool_manager_v6.entrypoint,
                    self.local_mempool_manager_v6
                )
            )

        # Run bundle tasks + (optional) sweep tasks concurrently. The
        # sweep coroutines mutate user_operations_to_monitor_*; the
        # bundle coroutines don't touch those dicts, so this is safe.
        # Sweeps are auxiliary — isolate their exceptions so a sweep
        # failure doesn't drop the committed bundle output. Bundle-task
        # exceptions still propagate (they're the user-facing latency
        # path and must surface).
        bundle_results = await asyncio.gather(*bundle_tasks)
        if sweep_tasks:
            sweep_results = await asyncio.gather(
                *sweep_tasks, return_exceptions=True
            )
            for res in sweep_results:
                if isinstance(res, BaseException):
                    logging.error(
                        "monitor sweep failed; bundle output unaffected",
                        exc_info=res,
                    )
        user_operations_to_bundle_v9 = cast(dict[str, UserOperationV7V8V9], bundle_results[0])
        self.bundles_to_send_v9.append(user_operations_to_bundle_v9)
        self.user_operations_to_monitor_v9 |= copy.deepcopy(user_operations_to_bundle_v9)

        user_operations_to_bundle_v8 = cast(dict[str, UserOperationV7V8V9], bundle_results[1])
        self.bundles_to_send_v8.append(user_operations_to_bundle_v8)
        self.user_operations_to_monitor_v8 |= copy.deepcopy(user_operations_to_bundle_v8)

        user_operations_to_bundle_v7 = cast(dict[str, UserOperationV7V8V9], bundle_results[2])
        self.bundles_to_send_v7.append(user_operations_to_bundle_v7)
        self.user_operations_to_monitor_v7 |= copy.deepcopy(user_operations_to_bundle_v7)

        if self.local_mempool_manager_v6 is not None:
            if self.bundles_to_send_v6 is None:
                self.bundles_to_send_v6 = []
            user_operations_to_bundle_v6 = cast(dict[str, UserOperationV6], bundle_results[3])
            self.bundles_to_send_v6.append(user_operations_to_bundle_v6)
            self.user_operations_to_monitor_v6 |= copy.deepcopy(
                user_operations_to_bundle_v6)

    def _secret_for_mempool(
        self,
        mempool_manager: (
            LocalMempoolManagerV9
            | LocalMempoolManagerV8
            | LocalMempoolManagerV7
            | LocalMempoolManagerV6
        ),
    ) -> tuple[Address, str]:
        if isinstance(mempool_manager, LocalMempoolManagerV9):
            return self.bundler_secrets_per_ep["v9"]
        if isinstance(mempool_manager, LocalMempoolManagerV8):
            return self.bundler_secrets_per_ep["v8"]
        if isinstance(mempool_manager, LocalMempoolManagerV7):
            return self.bundler_secrets_per_ep["v7"]
        return self.bundler_secrets_per_ep["v6"]

    async def send_bundle(
        self,
        user_operations: list[UserOperationV7V8V9] | list[UserOperationV6],
        mempool_manager: LocalMempoolManagerV8 | LocalMempoolManagerV7 | LocalMempoolManagerV6,
        highest_verified_at_block: int
    ) -> None:
        if len(user_operations) == 0:
            return
        bundler_address = self._secret_for_mempool(mempool_manager)[0]
        # Taken before the first await so same-key sends queue in the
        # order send_next_bundle created them (asyncio.Lock is FIFO).
        lock = self._send_locks.setdefault(bundler_address, asyncio.Lock())
        async with lock:
            await self._send_bundle_locked(
                user_operations, mempool_manager, highest_verified_at_block
            )

    def _monitor_set_for_entrypoint(self, entrypoint: str) -> dict:
        """The monitor set of the EntryPoint at ``entrypoint`` (empty
        dict for an address that is none of the configured ones)."""
        managers_and_sets = [
            (self.local_mempool_manager_v9, self.user_operations_to_monitor_v9),
            (self.local_mempool_manager_v8, self.user_operations_to_monitor_v8),
            (self.local_mempool_manager_v7, self.user_operations_to_monitor_v7),
            (self.local_mempool_manager_v6, self.user_operations_to_monitor_v6),
        ]
        for manager, monitor_set in managers_and_sets:
            if manager is not None and \
                    manager.entrypoint.lower() == entrypoint.lower():
                return monitor_set
        return {}

    def _nonce_held_by_other_entrypoint(
        self,
        last_sent: SentBundleFees | None,
        entrypoint: str,
    ) -> bool:
        """True when the bundler EOA's current nonce is taken by another
        EntryPoint's bundle that is still being chased.

        EntryPoints sharing a bundler key share its nonce, and one nonce
        carries one tx. Sending this bundle now would not add a second tx
        — it would replace the other EntryPoint's, which then replaces
        this one on its next round, each swap costing a replacement
        step. So the later bundle waits: its userops stay in the monitor
        set and are re-bundled on a following round.

        "Still being chased" = the other EntryPoint has userops in its
        monitor set. Once it has none (they landed, or were given up
        on), its tx is an orphan and this bundle may replace it.
        """
        if last_sent is None or last_sent.entrypoint is None:
            return False
        if last_sent.entrypoint.lower() == entrypoint.lower():
            return False
        return bool(self._monitor_set_for_entrypoint(last_sent.entrypoint))

    async def _bundle_tip_quote(
        self,
        last_sent: SentBundleFees | None,
        user_operations: list[UserOperationV7V8V9] | list[UserOperationV6],
        gas_price_snapshot: GasPriceSnapshot,
        was_refused: bool,
    ) -> tuple[int, bool]:
        """The tip quote to price the bundle tx from, and whether there
        are two quotes to move between (so the caller should start the
        pending-block count when this is a first send).

        Two quotes are available: the node's eth_maxPriorityFeePerGas
        and the conservative tip recent blocks paid (eth_feeHistory).

        - The LOWER of the two for a first send and while the tx has
          been pending fewer than FEE_HISTORY_TIP_AFTER_BLOCKS blocks.
        - The HIGHER of the two once it has been pending that long, or
          when ``was_refused`` (a pool turned a bundle tx down as
          underpriced, so the lower quote is below what nodes take).
          Where the higher one is the eth_feeHistory tip, it is limited
          to what the userops themselves pay or, where they pay less,
          to FEE_HISTORY_TIP_SUBSIDY_PERCENT of the node's gas price.
          The node's quote is not limited: it is what every bundle was
          sent at before eth_feeHistory was consulted at all.

        With no usable eth_feeHistory sample this is the node's quote.
        """
        node_tip = gas_price_snapshot.max_priority_fee_per_gas
        assert node_tip is not None
        sample = await self.fee_history_tips.get()
        if sample is None or sample.conservative_tip is None:
            return node_tip, False
        recent_tip = sample.conservative_tip

        blocks_pending = 0
        if last_sent is not None:
            if last_sent.pending_since_block is None:
                # The read at the first send failed; start counting now.
                last_sent.pending_since_block = await self._read_chain_head()
            if last_sent.pending_since_block is not None:
                # The start is the head read from the node at send time.
                # The end is the sample's head, which can be a few
                # seconds old (it is cached) and so can only undercount:
                # the move to the higher quote comes late, never early.
                blocks_pending = (
                    sample.latest_block - last_sent.pending_since_block)
        lower_tip = min(node_tip, recent_tip)
        if not was_refused and blocks_pending < FEE_HISTORY_TIP_AFTER_BLOCKS:
            return lower_tip, True

        higher_tip = node_tip
        if recent_tip > node_tip:
            # What the userops themselves pay as a tip. The EntryPoint
            # refunds each one at min(maxFeePerGas, base fee +
            # maxPriorityFeePerGas), so its tip is whatever of that is
            # left above the base fee, not its maxPriorityFeePerGas: a
            # userop with maxPriorityFeePerGas set equal to a tight
            # maxFeePerGas (a common wallet default) funds almost none.
            # The lowest one in the bundle is the tip the bundler can
            # pay on every unit of gas for free.
            base_fee = max(gas_price_snapshot.max_fee_per_gas - node_tip, 1)
            user_operations_tip = min(
                max(
                    0,
                    min(
                        user_operation.max_fee_per_gas,
                        base_fee + user_operation.max_priority_fee_per_gas,
                    ) - base_fee,
                )
                for user_operation in user_operations
            )
            affordable_tip = max(
                user_operations_tip,
                gas_price_snapshot.max_fee_per_gas
                * FEE_HISTORY_TIP_SUBSIDY_PERCENT // 100,
            )
            higher_tip = max(node_tip, min(recent_tip, affordable_tip))
        if higher_tip > lower_tip and last_sent is not None:
            logging.info(
                (
                    "A node refused the bundle transaction as underpriced"
                    if blocks_pending < FEE_HISTORY_TIP_AFTER_BLOCKS
                    else "Bundle transaction pending for "
                    f"{blocks_pending} blocks"
                )
                + f" at a tip quote of {lower_tip} wei; pricing the tip "
                f"from the higher quote: {higher_tip} wei (node quotes "
                f"{node_tip} wei, recent blocks paid {recent_tip} wei)."
            )
        return higher_tip, True

    async def _read_chain_head(self) -> int | None:
        """The chain head, read from the node now; None if the read
        fails. Starts a bundle tx's pending-block count. Not taken from
        the eth_feeHistory sample: that is cached, and after a failed
        fetch can be a minute old, so a count started from it would
        include blocks that landed before the tx was sent and move the
        tip to the higher quote too early."""
        for node_url in self.ethereum_node_urls:
            try:
                result = await asyncio.wait_for(
                    send_rpc_request_once(node_url, "eth_blockNumber"),
                    timeout=CHAIN_HEAD_READ_TIMEOUT_S,
                )
                return int(result, 16)
            except Exception:
                continue
        return None

    async def _send_bundle_locked(
        self,
        user_operations: list[UserOperationV7V8V9] | list[UserOperationV6],
        mempool_manager: LocalMempoolManagerV8 | LocalMempoolManagerV7 | LocalMempoolManagerV6,
        highest_verified_at_block: int,
        force_replacement: bool = False,
        refused_tx_id: str | None = None,
    ) -> None:
        """Body of send_bundle; the caller holds the EOA's send lock.

        ``force_replacement`` and ``refused_tx_id`` are only set by this
        method's own retries: the first asks for a replacement step even
        though the quote has not moved, the second is the tx the pools
        just refused, so a retry that would sign that same tx again
        stops instead of looping.
        """
        entrypoint = mempool_manager.entrypoint
        num_of_user_operations = len(user_operations)
        bundler_address, bundler_private_key = self._secret_for_mempool(
            mempool_manager)
        logging.info(
            f"Attempting to send bundle with {num_of_user_operations} user operations."
        )

        # Gas-price values come from the gas-price cache so each bundle
        # round drops two RPCs (eth_gasPrice + eth_maxPriorityFeePerGas)
        # off the upstream node. Read it BEFORE building the RPC coroutines
        # below: in background mode the read never touches the network and
        # raises GasPriceUnavailableError only while the cache has never
        # been populated (eth node unreachable since startup); in lazy mode
        # it may fetch first and raises when that fetch fails. Either way,
        # raising here skips the round without having already fired the
        # bundle estimate + nonce RPCs — asyncio.gather does not cancel
        # its siblings when one of them fails.
        try:
            gas_price_snapshot = await self.gas_price_cache.get_snapshot()
        except GasPriceUnavailableError as err:
            logging.error(f"sending bundle skipped: {err}")
            return

        call_data_and_call_gas_limit_op = self.create_bundle_calldata_and_estimate_gas(
            user_operations,
            bundler_address,
            entrypoint,
            highest_verified_at_block
        )

        nonce_op = send_rpc_request_to_eth_client(
            self.ethereum_node_urls,
            "eth_getTransactionCount",
            [bundler_address, "latest"], None, "result"
        )

        try:
            (
                call_data_tuple,
                nonce_result,
            ) = await asyncio.gather(
                call_data_and_call_gas_limit_op,
                nonce_op,
            )
        except ExecutionException as err:
            logging.error(f"Sending bundle failed with erro: {err.message}")
            return
        except Exception:
            # The gathered RPCs can raise transport errors or a malformed-
            # response ValueError. Skipping the bundle round cleanly is
            # preferable to leaking and aborting the entire cron task —
            # the next tick retries.
            logging.error(
                "sending bundle failed: bundle estimate or nonce fetch errored",
                exc_info=True,
            )
            return

        call_data, bundle_gas_limit, merged_storage_map, auth_list = call_data_tuple

        if call_data is None or bundle_gas_limit is None:
            logging.debug(
                "Sending bundle failed. failed call data or gas estimation.")
            return

        tx_gas_hex = hex(self.bundle_transaction_gas(bundle_gas_limit))

        nonce = nonce_result["result"]

        gas_price_percentage_multiplier = (
            self.gas_price_percentage_multiplier.get(bundler_address, 100)
        )

        block_max_fee_per_gas_dec = gas_price_snapshot.max_fee_per_gas
        block_max_fee_per_gas_dec_mod = math.ceil(
            block_max_fee_per_gas_dec
            * (self.max_fee_per_gas_percentage_multiplier / 100)
            * (gas_price_percentage_multiplier / 100)
        )
        def scaled_tip(quoted_tip: int) -> int:
            """A tip quote with the operator's multiplier and the
            underpriced-replacement multiplier applied; at least 1."""
            return max(1, math.ceil(
                quoted_tip
                * (self.max_priority_fee_per_gas_percentage_multiplier / 100)
                * (gas_price_percentage_multiplier / 100)
            ))

        # No tip in legacy mode and on HyperEVM — the cache also skips
        # fetching eth_maxPriorityFeePerGas in these cases, so the
        # snapshot value is None. The tip itself is worked out further
        # down, once it is known whether a bundle tx is already pending
        # at this nonce.
        has_tip = not (
            self.is_legacy_mode or
            self.chain_id == 999 or self.chain_id == 998
        )

        def sign_bundle_tx(
            max_fee_per_gas: int, max_priority_fee_per_gas: int | None
        ) -> tuple[str, str, str]:
            """Sign the bundle at the given fees. Returns the raw tx and
            the fee-cap / tip hex strings actually signed."""
            max_fee_per_gas_hex = hex(max_fee_per_gas)
            max_priority_fee_per_gas_hex = "0x0"
            if max_priority_fee_per_gas is not None:
                # max priority fee per gas can't be higher than max fee per gas
                max_priority_fee_per_gas_hex = hex(
                    min(max_priority_fee_per_gas, max_fee_per_gas))

            if len(auth_list) == 0:
                txnDict = {
                    "chainId": self.chain_id,
                    "from": bundler_address,
                    "to": entrypoint,
                    "nonce": nonce,
                    "gas": tx_gas_hex,
                    "data": call_data,
                }

                if self.is_legacy_mode:
                    txnDict.update(
                        {
                            "gasPrice": max_fee_per_gas_hex,
                        }
                    )
                else:
                    txnDict.update(
                        {
                            "maxFeePerGas": max_fee_per_gas_hex,
                            "maxPriorityFeePerGas": max_priority_fee_per_gas_hex,
                        }
                    )
                sign_store_txn = Account.sign_transaction(
                    txnDict, private_key=bundler_private_key
                )
                raw = "0x" + sign_store_txn.raw_transaction.hex()
            else:
                raw = create_and_sign_eip7702_raw_transaction(
                    chain_id_hex=hex(self.chain_id),
                    nonce_hex=nonce,
                    max_priority_fee_per_gas_hex=max_priority_fee_per_gas_hex,
                    max_fee_per_gas_hex=max_fee_per_gas_hex,
                    gas_limit_hex=tx_gas_hex,
                    destination=entrypoint,
                    value_hex="0x",
                    data=call_data,
                    authorization_list=auth_list,
                    eoa_private_key=bundler_private_key
                )
            return raw, max_fee_per_gas_hex, max_priority_fee_per_gas_hex

        # While the EOA's nonce has not advanced, this send competes with
        # the bundle tx already sitting in the pools at that nonce, so it
        # is priced off that tx and not off the fresh quote alone: never
        # below it, and a full replacement step above it whenever the tx
        # differs. Without this a re-send during a rising base fee is a
        # few percent dearer than the pending tx, every pool refuses it
        # as an underpriced replacement, and the pending tx — by then
        # below the base fee — blocks the nonce.
        nonce_dec = int(nonce, 16)
        last_sent = self.last_sent_bundle_fees.get(bundler_address)
        if last_sent is not None and last_sent.nonce != nonce_dec:
            last_sent = None  # nonce moved on; nothing left to outbid

        if self._nonce_held_by_other_entrypoint(last_sent, entrypoint):
            assert last_sent is not None
            deferred = self._deferred_entrypoints.setdefault(
                bundler_address, [])
            if entrypoint not in deferred:
                deferred.append(entrypoint)
            logging.info(
                f"Holding back bundle with {num_of_user_operations} user "
                f"operations for entrypoint {entrypoint}: bundler nonce "
                f"{nonce} is taken by the pending bundle for entrypoint "
                f"{last_sent.entrypoint} (same bundler key). It goes first "
                "once that bundle lands."
            )
            return

        # The tip quote the bundle tx and its ceiling are priced from
        # (see _bundle_tip_quote). Where it is above the node's own
        # quote the fee cap is raised by the difference: eth_gasPrice
        # only leaves room for the node's tip suggestion on top of the
        # base fee, and the tip actually paid is limited to fee cap
        # minus base fee.
        block_max_priority_fee_per_gas_dec_mod: int | None = None
        quoted_tip: int | None = None
        count_pending_blocks = False
        fee_cap_lift = 0
        if has_tip:
            assert gas_price_snapshot.max_priority_fee_per_gas is not None
            quoted_tip, count_pending_blocks = await self._bundle_tip_quote(
                last_sent, user_operations, gas_price_snapshot,
                # Above 100% only after a pool refused a bundle tx from
                # this EOA as underpriced.
                was_refused=gas_price_percentage_multiplier > 100,
            )
            block_max_priority_fee_per_gas_dec_mod = scaled_tip(quoted_tip)
            fee_cap_lift = max(
                0,
                block_max_priority_fee_per_gas_dec_mod
                - scaled_tip(gas_price_snapshot.max_priority_fee_per_gas),
            )
            block_max_fee_per_gas_dec_mod += fee_cap_lift

        # Ceilings on what is actually paid (--bundle_tip_cap_multiplier).
        # They bound the replacement steps below AND the 30%-per-retry
        # multiplier above, so neither can take the price past N times
        # the normal one. EIP-1559: the tip. Legacy mode: the gas price
        # itself, which is paid in full. The tip ceiling is measured
        # against the quote in use, so it does not hold the tip at the
        # lower quote once the higher one has taken over.
        max_tip: int | None = None
        max_fee: int | None = None
        min_replacement_fee: int | None = None
        if block_max_priority_fee_per_gas_dec_mod is not None:
            assert quoted_tip is not None
            max_tip = bundle_cost_ceiling(
                quoted_tip,
                self.max_priority_fee_per_gas_percentage_multiplier,
                self.bundle_tip_cap_multiplier,
            )
        if self.is_legacy_mode:
            max_fee = bundle_cost_ceiling(
                block_max_fee_per_gas_dec,
                self.max_fee_per_gas_percentage_multiplier,
                self.bundle_tip_cap_multiplier,
            )
        else:
            # A replacement's fee cap is free headroom outside legacy
            # mode; make it large enough that one replacement is enough.
            min_replacement_fee = math.ceil(
                block_max_fee_per_gas_dec
                * (REPLACEMENT_FEE_CAP_HEADROOM_PERCENT / 100)
            ) + fee_cap_lift

        def priced(force_bump: bool) -> tuple[int, int | None]:
            return replacement_fees(
                last_sent,
                nonce_dec,
                block_max_fee_per_gas_dec_mod,
                block_max_priority_fee_per_gas_dec_mod,
                force_bump=force_bump,
                max_tip=max_tip,
                min_replacement_fee=min_replacement_fee,
                max_fee=max_fee,
            )

        sent_max_fee_per_gas, sent_max_priority_fee_per_gas = priced(
            force_replacement)
        (
            raw_transaction,
            block_max_fee_per_gas_hex,
            block_max_priority_fee_per_gas_hex,
        ) = sign_bundle_tx(sent_max_fee_per_gas, sent_max_priority_fee_per_gas)
        if (
            last_sent is not None
            and sent_max_fee_per_gas == last_sent.max_fee_per_gas
            and sent_max_priority_fee_per_gas
            == last_sent.max_priority_fee_per_gas
            and _raw_tx_id(raw_transaction) not in last_sent.tx_ids
        ):
            # Same fees as the pending tx but a different tx: the bundle
            # itself changed (other userops, other gas limit, another
            # EntryPoint). That is a replacement too, so it needs the
            # bump whatever the quote.
            sent_max_fee_per_gas, sent_max_priority_fee_per_gas = priced(True)
            (
                raw_transaction,
                block_max_fee_per_gas_hex,
                block_max_priority_fee_per_gas_hex,
            ) = sign_bundle_tx(
                sent_max_fee_per_gas, sent_max_priority_fee_per_gas)

        tx_id = _raw_tx_id(raw_transaction)
        # The tx already sitting in the pools, sent again untouched.
        is_rebroadcast = last_sent is not None and tx_id in last_sent.tx_ids
        if refused_tx_id is not None and tx_id == refused_tx_id:
            # The retry changed nothing the pools care about (the price
            # is at its ceiling), so they would refuse it again.
            logging.warning(
                "Not re-sending the bundle: the retry is the same "
                "transaction the nodes just refused (the price is at its "
                "ceiling). Waiting for the pending bundle transaction or "
                "for the node's fee quote to rise."
            )
            return

        logging.info(
            f"Sending bundle with {num_of_user_operations} user operations, "
            f"gas: {tx_gas_hex}, "
            f"maxFeePerGas: {block_max_fee_per_gas_hex}, "
            f"maxPriorityFeePerGas: {block_max_priority_fee_per_gas_hex}"
        )

        if self.conditional_rpc is not None and merged_storage_map is not None:
            if self.conditional_rpc == ConditionalRpc.eth:
                method = "eth_sendRawTransactionConditional"
            else:
                method = "pfl_sendRawTransactionConditional"
            result = await send_rpc_request_to_eth_client(
                self.bundle_node_urls,
                method,
                [
                    raw_transaction,
                    {"knownAccounts": merged_storage_map}
                ]
            )
        elif self.flashbots_protect_node_urls is not None:
            result = await send_rpc_request_to_eth_client(
                self.flashbots_protect_node_urls,
                "eth_sendPrivateRawTransaction",
                [
                    raw_transaction,
                    {"fast": True}
                ],
                (bundler_address, bundler_private_key)
            )
        else:
            result = await self.broadcast_raw_transaction(
                raw_transaction, is_rebroadcast=is_rebroadcast)

        if "error" in result:
            if "message" in result["error"]:
                # "Already known" for the tx that is already pending is
                # the expected answer to a re-broadcast, not a failure.
                if not (
                    is_rebroadcast
                    and _is_tx_pool_stuck_error(result["error"])
                ):
                    logging.error(
                        "Failed to send bundle." + str(result["error"]))
                # ErrInvalidSender is returned if the transaction
                # contains an invalid signature.
                if "invalid sender" in result["error"]["message"]:
                    pass  # todo
                # ErrAlreadyKnown is returned if the transactions is already
                # contained within the pool.
                # or
                # ErrUnderpriced is returned if a transaction's gas price
                # is below the minimum configured for the transaction pool.
                # or
                # ErrReplaceUnderpriced is returned if a transaction is
                # attempted to be replaced with a different one without
                # the required price bump.
                elif _is_tx_pool_stuck_error(result["error"]) and is_rebroadcast:
                    # The pools already hold this exact tx, and it is
                    # priced at or above the current quote (otherwise a
                    # replacement would have been signed). That is not
                    # underpricing: it is waiting for a block. Keep the
                    # userops pointed at it and leave the price alone.
                    assert last_sent is not None
                    self.update_monitor_status_transation_hash(
                        user_operations, _raw_tx_hash(raw_transaction))
                    pending_for = time.monotonic() - last_sent.sent_at
                    if pending_for < STUCK_REBROADCAST_PATIENCE_S:
                        logging.info(
                            "Bundle transaction is already pending at these "
                            f"fees ({pending_for:.0f}s); not raising them."
                        )
                    else:
                        # ... unless it has waited long enough that
                        # something else must be wrong. One replacement
                        # step, not the 30% multiplier: the quote is not
                        # what is behind.
                        logging.warning(
                            "Bundle transaction still pending after "
                            f"{pending_for:.0f}s; replacing it one step up."
                        )
                        await self._send_bundle_locked(
                            user_operations, mempool_manager,
                            highest_verified_at_block,
                            force_replacement=True,
                            refused_tx_id=tx_id,
                        )
                elif _is_tx_pool_stuck_error(result["error"]):
                    # A tx the pools do not hold was refused: they hold
                    # another one at this nonce that outbids it.
                    # With several bundle nodes, broadcast_raw_transaction
                    # only surfaces a stuck error when NO node accepted
                    # the tx fresh, so reaching here means the pending
                    # bundle is genuinely underpriced rather than merely
                    # unpropagated.
                    # retry sending useroperations with higher gas price
                    # if the gas_price_percentage_multiplier reached 600,
                    # drop all user_operations
                    if gas_price_percentage_multiplier <= 600:
                        gas_price_percentage_multiplier += 30
                        self.gas_price_percentage_multiplier[
                            bundler_address
                        ] = gas_price_percentage_multiplier
                        logging.warning(
                            str(result["error"]["message"]) +
                            " increasing bundle gas price by 30% "
                            "- gas_price_percentage_multiplier now is "
                            f"{gas_price_percentage_multiplier}%"
                        )

                        await self._send_bundle_locked(
                            user_operations, mempool_manager,
                            highest_verified_at_block,
                            force_replacement=force_replacement,
                            refused_tx_id=tx_id,
                        )
                    else:
                        logging.error(
                            "Failed to send bundle. Dropping all user operations"
                            + str(result["error"])
                        )
                # ErrAccountLimitExceeded is returned if a transaction would
                # exceed the number allowed by a pool for a single account.
                elif "account limit exceeded" in result["error"]["message"]:
                    pass  # todo
                # ErrGasLimit is returned if a transaction's requested gas
                # limit exceeds the maximum allowance of the current block.
                elif "exceeds block gas limit" in result["error"]["message"]:
                    pass  # todo
                # ErrNegativeValue is a sanity error to ensure no one is able
                # to specify a transaction with a negative value.
                elif "negative value" in result["error"]["message"]:
                    pass  # todo
                # ErrOversizedData is returned if the input data of
                # a transaction is greater than some meaningful limit a user
                # might use. This is not a consensus error making
                # the transaction invalid, rather a DOS protection.
                elif "oversized data" in result["error"]["message"]:
                    pass  # todo
                # ErrFutureReplacePending is returned if a future transaction
                # replaces a pending one. Future transactions should only
                # be able to replace other future transactions.
                elif (
                    "future transaction tries to replace pending"
                    in result["error"]["message"]
                ):
                    pass  # todo
                else:
                    logging.error(
                        "Failed to send bundle. Dropping all user operations"
                        + str(result["error"])
                    )
            else:
                logging.error(
                    "Failed to send bundle. Dropping all user operations"
                    + str(result["error"])
                )
        else:
            transaction_hash = result["result"]
            logging.info(
                "Bundle was sent with transaction hash : " + transaction_hash)
            # Remember what is now pending at this nonce so the next send
            # from this EOA is priced as a replacement of it. Only on a
            # successful send: a tx every node refused is in no pool, so
            # there is nothing to outbid. The tip is recorded as signed
            # (i.e. after the "not above the fee cap" clamp).
            signed_tip = (
                None if sent_max_priority_fee_per_gas is None
                else int(block_max_priority_fee_per_gas_hex, 16)
            )
            # A first tx at this nonce starts the pending-block count at
            # the head as it is now, just after the send; a replacement
            # keeps the block the nonce has been stuck since.
            if last_sent is not None:
                pending_since_block = last_sent.pending_since_block
            elif count_pending_blocks:
                pending_since_block = await self._read_chain_head()
            else:
                pending_since_block = None
            if (
                last_sent is not None
                and last_sent.max_fee_per_gas == sent_max_fee_per_gas
                and last_sent.max_priority_fee_per_gas == signed_tip
            ):
                last_sent.tx_ids.add(tx_id)
                # Whose bundle holds the nonce follows the latest tx.
                last_sent.entrypoint = entrypoint
            else:
                self.last_sent_bundle_fees[bundler_address] = SentBundleFees(
                    nonce=nonce_dec,
                    max_fee_per_gas=sent_max_fee_per_gas,
                    max_priority_fee_per_gas=signed_tip,
                    tx_ids={tx_id},
                    entrypoint=entrypoint,
                    pending_since_block=pending_since_block,
                )
            # This EntryPoint got its turn on the shared nonce.
            deferred = self._deferred_entrypoints.get(bundler_address)
            if deferred and entrypoint in deferred:
                deferred.remove(entrypoint)
            # NOTE: do not reset gas_price_percentage_multiplier here.
            # eth_sendRawTransaction returning a hash only means the node
            # accepted the tx into its mempool — the previous bundle from
            # this EOA is likely still pending at whatever price got us
            # here, and resetting to 100% would force the next round to
            # re-climb via ~15 recursive underpriced-replacement retries
            # before it can replace the pending tx. The multiplier is
            # reset instead when the monitor sweep confirms the userop
            # landed on chain (or gives up on it), i.e. when we know the
            # nonce actually advanced.

            self.update_monitor_status_transation_hash(
                user_operations,
                transaction_hash,
            )
            # todo : check if bundle was included on chain
            for user_operation in user_operations:
                BundlerManager.update_included_status(
                    mempool_manager,
                    user_operation.sender_address,
                    user_operation.factory_address_lowercase,
                    user_operation.paymaster_address_lowercase,
                )

    async def broadcast_raw_transaction(
        self, raw_transaction: str, is_rebroadcast: bool = False
    ) -> dict:
        """eth_sendRawTransaction fan-out across every bundle node.

        Sends the same signed tx to all ``bundle_node_urls`` in parallel
        and folds the answers into one JSON-RPC-shaped dict so the
        caller's error handling stays unchanged. Returns as soon as any
        node accepts the tx; sends still in flight at that point are left
        running (supervised via ``_broadcast_tasks``) so a slow node still
        gets its attempt and its answer is logged when it lands.
        Precedence once every node has answered:

        1. any node returned a hash for the FIRST time for this tx →
           ``{"result": hash}``. The tx is in at least one pool that
           didn't already have it, so even if the primary said "already
           known" this round was a propagation problem, not a pricing
           one — no fee bump.
        2. no first-time hash, and at least one node either answered with
           a tx-pool "stuck" error or returned a hash for a tx it had
           already accepted on an earlier round → a stuck error. A pool
           that holds a tx answers "already known" to a re-send, so a
           repeat accept comes from a node that answers every send with
           a hash (an RPC proxy or relay) or one that has since dropped
           the tx; either way it says nothing about the tx making
           progress, and letting it count as a fresh accept starves the
           fee bump for as long as that node is configured. This is the
           signal send_bundle bumps on.
        3. no hash, no stuck, at least one permanent RPC error → that
           error (invalid sender, oversized data, ...), handled as before.
           A permanent rejection is not outranked by a transient one from
           another node: the tx itself is bad and retrying can't fix it.
        4. only transient errors and/or unreachable nodes → fall back to
           the retrying single-node path, which is exactly what a one-node
           config does today when its node is down or rate limited.

        A single configured node skips the fan-out entirely and keeps the
        retrying call; the only difference there is the repeat-accept
        rule above, applied to that one node.

        ``is_rebroadcast`` says the caller is re-sending the tx already
        pending, so "no node accepted it fresh" is the expected outcome
        and is logged at INFO instead of WARNING. The result is the same.
        """
        not_fresh_log = logging.info if is_rebroadcast else logging.warning
        nodes = self.bundle_node_urls
        tx_id = _raw_tx_id(raw_transaction)

        def accepted_before(node_index: int) -> bool:
            return node_index in self._accepted_broadcasts.get(tx_id, ())

        if len(nodes) <= 1:
            result = await send_rpc_request_to_eth_client(
                nodes, "eth_sendRawTransaction", [raw_transaction],
            )
            if isinstance(result, dict) and isinstance(
                    result.get("result"), str):
                if accepted_before(0):
                    logging.warning(
                        "bundle tx broadcast: the node returned a hash for "
                        "a tx it had already accepted; treating it as "
                        "already known"
                    )
                    return {"error": REPEAT_ACCEPT_ERROR}
                self._note_broadcast_accepted(tx_id, 0)
            return result

        async def send_one(url: str) -> object:
            try:
                return await asyncio.wait_for(
                    send_rpc_request_to_eth_client_no_retry(
                        url, "eth_sendRawTransaction", [raw_transaction],
                    ),
                    timeout=BROADCAST_NODE_TIMEOUT_S,
                )
            except Exception as exc:  # transport, timeout, malformed JSON
                return exc

        # 0-based index per task: is_retryable_rpc_error's erpc special
        # case keys on index 0, and the log lines below print index + 1.
        node_index_by_task = {
            asyncio.create_task(send_one(url)): idx
            for idx, url in enumerate(nodes)
        }
        # "repeat" = returned a hash, but had already accepted this exact
        # tx on an earlier round (see precedence rule 2 in the docstring).
        buckets: dict[str, list[tuple[int, object]]] = {
            "accepted": [], "repeat": [], "stuck": [], "permanent": [],
            "retryable": [], "unreachable": [],
        }

        def fmt(kind: str) -> str:
            return ",".join(str(idx + 1) for idx, _ in buckets[kind]) or "-"

        def fmt_stuck() -> str:
            # Print each node's own wording: "already known" and
            # "replacement transaction underpriced" both land in this
            # bucket but mean different things to whoever reads the log.
            return ", ".join(
                f"{idx + 1} ({payload.get('message')})"
                if isinstance(payload, dict) else str(idx + 1)
                for idx, payload in buckets["stuck"]
            ) or "-"

        def summary() -> str:
            return (
                f"accepted by node(s) {fmt('accepted')}; "
                f"re-accepted by {fmt('repeat')}; "
                f"already known on {fmt_stuck()}; "
                f"rejected by {fmt('permanent')}; "
                f"transient errors on {fmt('retryable')}; "
                f"unreachable {fmt('unreachable')} "
                f"(of {len(nodes)})"
            )

        pending = set(node_index_by_task)
        # Set once a repeat accept is the best answer so far: from then
        # on the stragglers get REPEAT_ACCEPT_GRACE_S in total, not their
        # full per-node timeout.
        grace_deadline: float | None = None
        while pending:
            wait_timeout: float | None = None
            if grace_deadline is not None:
                wait_timeout = max(0.0, grace_deadline - time.monotonic())
            try:
                done, pending = await asyncio.wait(
                    pending, timeout=wait_timeout,
                    return_when=asyncio.FIRST_COMPLETED
                )
            except asyncio.CancelledError:
                # asyncio.wait never cancels what it waits on, so if the
                # bundle round is cancelled mid-broadcast the per-node
                # sends would outlive it unsupervised. Cancel them, let
                # them unwind, then propagate. `pending` still holds the
                # set handed to wait(), i.e. every task not yet classified.
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                raise
            for task in done:
                idx = node_index_by_task[task]
                kind, payload = _classify_send_raw_tx_response(
                    task.result(), idx
                )
                if kind == "accepted":
                    if accepted_before(idx):
                        kind = "repeat"
                    else:
                        self._note_broadcast_accepted(tx_id, idx)
                buckets[kind].append((idx, payload))
            if buckets["accepted"] and pending:
                # Don't make the bundle round wait on the stragglers: the
                # tx is already in a pool. Keep them running so every node
                # gets its attempt, and log what they say when they answer.
                self._supervise_stragglers(pending, node_index_by_task, tx_id)
                logging.info(
                    f"bundle tx broadcast: {summary()}; "
                    f"still awaiting node(s) "
                    f"{','.join(str(node_index_by_task[t] + 1) for t in pending)}"
                )
                return {"result": buckets["accepted"][0][1]}
            if buckets["repeat"] and pending:
                if grace_deadline is None:
                    grace_deadline = time.monotonic() + REPEAT_ACCEPT_GRACE_S
                elif not done:
                    # Grace is up. A repeat accept is all there is: hand
                    # that to send_bundle and leave the slow nodes to
                    # finish under supervision, as on a first accept.
                    waiting_on = ",".join(
                        str(node_index_by_task[t] + 1) for t in pending)
                    self._supervise_stragglers(
                        pending, node_index_by_task, tx_id)
                    not_fresh_log(
                        "bundle tx broadcast: no node accepted the tx "
                        f"fresh; {summary()}; "
                        f"still awaiting node(s) {waiting_on}"
                    )
                    if buckets["stuck"]:
                        return {"error": buckets["stuck"][0][1]}
                    return {"error": REPEAT_ACCEPT_ERROR}

        if buckets["accepted"]:
            logging.info(f"bundle tx broadcast: {summary()}")
            return {"result": buckets["accepted"][0][1]}
        if buckets["stuck"] or buckets["repeat"]:
            not_fresh_log(
                f"bundle tx broadcast: no node accepted the tx fresh; {summary()}"
            )
            if buckets["stuck"]:
                return {"error": buckets["stuck"][0][1]}
            return {"error": REPEAT_ACCEPT_ERROR}
        if buckets["permanent"]:
            logging.warning(f"bundle tx broadcast: {summary()}")
            return {"error": buckets["permanent"][0][1]}
        logging.warning(
            f"bundle tx broadcast: {summary()}; "
            "falling back to the retrying single-node send"
        )
        return await send_rpc_request_to_eth_client(
            nodes, "eth_sendRawTransaction", [raw_transaction],
        )

    def _supervise_stragglers(
        self,
        pending: set[asyncio.Task],
        node_index_by_task: dict[asyncio.Task, int],
        tx_id: str,
    ) -> None:
        """Keep fan-out sends that are still in flight running after the
        broadcast returns: hold a strong reference until each finishes,
        and log (and record) its answer when it lands."""
        for task in pending:
            self._broadcast_tasks.add(task)
            task.add_done_callback(self._broadcast_tasks.discard)
            task.add_done_callback(
                lambda t, idx=node_index_by_task[task]:
                    self._on_late_broadcast_response(t, idx, tx_id)
            )

    def _note_broadcast_accepted(self, tx_id: str, node_index: int) -> None:
        """Record that ``node_index`` returned a hash for this signed tx,
        so a later hash from the same node for the same tx is recognised
        as a repeat. Bounded: the oldest tx is forgotten first."""
        accepted_by = self._accepted_broadcasts.setdefault(tx_id, set())
        accepted_by.add(node_index)
        self._accepted_broadcasts.move_to_end(tx_id)
        while len(self._accepted_broadcasts) > ACCEPTED_BROADCASTS_MAX_ENTRIES:
            self._accepted_broadcasts.popitem(last=False)

    def _on_late_broadcast_response(
        self, task: asyncio.Task, node_index: int, tx_id: str
    ) -> None:
        """Done-callback for a straggler send: log its answer and, if it
        accepted the tx, remember that — a slow node's first accept must
        count the same as a fast node's when the tx is re-sent."""
        self._log_late_broadcast_response(task, node_index)
        if task.cancelled():
            return
        kind, _ = _classify_send_raw_tx_response(task.result(), node_index)
        if kind == "accepted":
            self._note_broadcast_accepted(tx_id, node_index)

    @staticmethod
    def _log_late_broadcast_response(task: asyncio.Task, node_index: int) -> None:
        """Done-callback for a fan-out send that finished after the
        broadcast had already returned on another node's accept. Purely
        informational: the bundle round moved on, nothing here feeds back
        into send_bundle."""
        if task.cancelled():
            logging.info(
                f"bundle tx broadcast: late send to node {node_index + 1} "
                "was cancelled"
            )
            return
        kind, payload = _classify_send_raw_tx_response(
            task.result(), node_index
        )
        logging.info(
            f"bundle tx broadcast: late answer from node {node_index + 1}: "
            f"{kind} ({payload!r})"
        )

    async def _should_reset_multiplier_on_give_up(
        self, bundler_address: Address
    ) -> bool:
        """Whether giving up on a userop may reset the EOA's
        underpriced-replacement multiplier to 100%.

        Yes when nothing of ours can still be pending: no bundle tx was
        ever recorded for this EOA, or its nonce has advanced past the
        recorded one. Also yes once the multiplier is past the 600% cap,
        so a nonce that never advances cannot pin it there — above the
        cap send_bundle stops climbing and just drops the bundle on a
        stuck error. Otherwise no, and no as well when the nonce can't
        be read: keeping a high multiplier for one more userop costs at
        most a larger fee cap, while resetting it under a pending tx is
        what leaves the nonce blocked.
        """
        if self.gas_price_percentage_multiplier.get(bundler_address, 100) > 600:
            return True
        last_sent = self.last_sent_bundle_fees.get(bundler_address)
        if last_sent is None:
            return True
        try:
            nonce_result = await asyncio.wait_for(
                send_rpc_request_to_eth_client(
                    self.ethereum_node_urls,
                    "eth_getTransactionCount",
                    [bundler_address, "latest"], None, "result"
                ),
                timeout=2.0,
            )
            return int(nonce_result["result"], 16) > last_sent.nonce
        except Exception:
            logging.debug(
                "bundler nonce fetch failed while giving up on a userop; "
                "keeping the gas price multiplier",
                exc_info=True,
            )
            return False

    async def remove_included_and_readd_to_mempool_userops_monitoring(
            self,
            user_operations_to_monitor: dict[str, UserOperationV7V8V9] | dict[str, UserOperationV6],
            entrypoint: str,
            local_mempool: LocalMempoolManagerV6 | LocalMempoolManagerV7 | LocalMempoolManagerV8
    ) -> None:
        # One eth_getLogs across the entire monitored set instead of one per
        # userop. Scans from the oldest monitored userop's validation block
        # forward; the helper buckets results by topic[1] (userOpHash) and
        # warms the per-userop logs cache for each hit.
        # Routed through ethereum_node_eth_get_logs_urls (falls back to
        # ethereum_node_urls when unset) so a dedicated logs node absorbs
        # this sweep. A logs node briefly behind head can only produce a
        # transient "still pending" miss — the next tick re-sweeps.
        if user_operations_to_monitor:
            validated_blocks = [
                int(op.validated_at_block_hex, 16)
                for op in user_operations_to_monitor.values()
                if op.validated_at_block_hex is not None
            ]
            if validated_blocks:
                # Resolve "latest" DIRECTLY from ethereum_node_eth_get_logs_urls
                # instead of going through latest_block_cache. The cache is
                # publish()-ed by validation paths that talk to
                # ethereum_node_urls; when validation is busy the cache holds
                # the eth-node's head, not the logs-node's. If the two nodes
                # are different providers and the logs node is even one block
                # behind, we'd query eth_getLogs with toBlock=<ethNodeHead>
                # against a node that hasn't ingested that block, and most
                # providers return an empty result (or "unknown block")
                # rather than blocking. That would make every freshly-
                # included userop look "still pending" until both nodes
                # converge — which under load is roughly never — so the
                # sweep never removes them from the monitor set, the 5 s
                # gate re-adds them to the mempool, and client resubmits
                # collide with "already in mempool" while validate_paymaster_deposit
                # runs out of headroom.
                #
                # One extra eth_getBlockByNumber per sweep tick is cheap
                # (bounded by MIN_INCLUSION_CHECK_AGE_S = 2 s per EP), and
                # keeps toBlock consistent with the node the eth_getLogs
                # will actually run against.
                to_block_hex_for_scan: str
                try:
                    head_res = await asyncio.wait_for(
                        send_rpc_request_to_eth_client(
                            self.ethereum_node_eth_get_logs_urls,
                            "eth_getBlockByNumber",
                            ["latest", False],
                        ),
                        timeout=2.0,
                    )
                    head_hex = (
                        head_res.get("result", {}).get("number")
                        if isinstance(head_res, dict) else None
                    )
                    to_block_hex_for_scan = (
                        head_hex if isinstance(head_hex, str) else "latest"
                    )
                except Exception:
                    # Fall back to "latest" — the helper will resolve it via
                    # the shared cache. That may be off-node, but skipping
                    # the sweep entirely on a transient head-fetch failure
                    # would be worse.
                    logging.debug(
                        "logs-node head fetch failed for coalesced sweep; "
                        "falling back to shared latest_block_cache",
                        exc_info=True,
                    )
                    to_block_hex_for_scan = "latest"

                user_operations_logs_by_hash = (
                    await get_user_operation_logs_for_many_hashes(
                        self.ethereum_node_eth_get_logs_urls,
                        list(user_operations_to_monitor.keys()),
                        entrypoint,
                        hex(min(validated_blocks)),
                        to_block_hex_for_scan,
                    )
                )
            else:
                # No monitored op has a known validation block (e.g. all are
                # mid-validation right after a restart). Skip the coalesced
                # scan this tick — the next tick will pick them up once
                # validation has stamped validated_at_block_hex.
                user_operations_logs_by_hash = {}
        else:
            user_operations_logs_by_hash = {}

        # Hashes that get removed from monitoring no matter what: either
        # successfully included on chain, or expired past the 20-attempt
        # threshold (giving up).
        unconditional_remove: list[str] = []
        # Stale-but-not-yet-given-up monitor entries that we're going to
        # try to re-add this tick. They're removed from monitoring ONLY if
        # the re-add either succeeds OR fails with a known error. An
        # unexpected exception (TypeError, transport error, etc.) leaves
        # the userop in monitor so the next tick retries — without this
        # split, c18aeb6's broad except silently deleted userops that
        # the bundler had no business dropping.
        stale_hashes_attempted: list[str] = []
        readd_completed: set[str] = set()
        user_operations_to_readd: list[UserOperationV6 | UserOperationV7V8V9] = []
        # Multiple userops in one bundle share the inclusion tx hash, so
        # dedupe before scheduling warmups to avoid redundant RPC round
        # trips for the same transaction.
        seen_warmup_tx_hashes: set[str] = set()
        # Every userop in this monitor set belongs to the same EP → same
        # bundler EOA, so resolve once and scope multiplier resets to it.
        bundler_address = self._secret_for_mempool(local_mempool)[0]
        # Answer to "does giving up on a userop reset this EOA's fee
        # multiplier?", resolved at most once per sweep (it costs an RPC)
        # and only if some userop is actually given up on.
        give_up_resets_multiplier: bool | None = None
        for user_operation in list(user_operations_to_monitor.values()):
            user_operation_log = user_operations_logs_by_hash.get(
                user_operation.user_operation_hash
            )
            if user_operation.last_add_to_mempool_date is None:
                # Inconsistent state — userop in monitor without a mempool-add
                # timestamp. add_user_operation always stamps this BEFORE the
                # op can reach the monitor set, so None here indicates either
                # a future code path that bypasses the mempool (p2p restore,
                # debug RPC) or a deepcopy edge case. Skip rather than asserting
                # (under -O the assert is a no-op and the next-line subtraction
                # would TypeError) — the next mempool roundtrip will populate
                # the timestamp and the next sweep will pick it up.
                logging.warning(
                    "monitor entry %s has no last_add_to_mempool_date; "
                    "skipping inclusion check this tick",
                    user_operation.user_operation_hash,
                )
                continue
            time_diff_sec = (
                datetime.now() - user_operation.last_add_to_mempool_date
            ).total_seconds()
            if user_operation_log is not None:
                logging.info(
                    f"user operation: {user_operation.user_operation_hash} "
                    "was included onchain after adding to mempool for "
                    f"{user_operation.number_of_add_to_mempool_attempts} times"
                )
                unconditional_remove.append(
                    user_operation.user_operation_hash)
                # This EP's bundler EOA landed a tx → its nonce advanced, so
                # any leftover multiplier accumulated while we waited for
                # this inclusion no longer applies. Reset only THIS EOA's
                # entry; other EPs may still be climbing under different
                # bundler_secrets.
                self.gas_price_percentage_multiplier[bundler_address] = 100
                # Preemptively warm the tx-by-hash and tx-receipt caches in
                # the background so the next client poll for this userop
                # finds them hot instead of paying two more RPC round trips.
                # The log entry's transactionHash is the only thing we need.
                log_entry = user_operation_log[0]
                tx_hash = log_entry.get("transactionHash")
                if tx_hash and tx_hash not in seen_warmup_tx_hashes:
                    seen_warmup_tx_hashes.add(tx_hash)
                    warmup_task = asyncio.create_task(
                        _warm_inclusion_caches(
                            self.ethereum_node_urls,
                            local_mempool.user_operation_handler,
                            tx_hash,
                        )
                    )
                    self._warmup_tasks.add(warmup_task)
                    warmup_task.add_done_callback(
                        self._warmup_tasks.discard
                    )
            elif user_operation.number_of_add_to_mempool_attempts > 20:
                logging.warning(
                    f"user operation: {user_operation.user_operation_hash} "
                    "was not included onchain yet after readding to mempool 20 times"
                    "-drooping the userop from the monitoring system"
                )
                unconditional_remove.append(
                    user_operation.user_operation_hash)
                # We're giving up on this userop. Its multiplier is stale
                # only if the EOA's nonce moved on; if the bundle tx we
                # were chasing is still pending at that nonce, the next
                # userop's bundle has to replace it, and dropping back to
                # 100% would start that bundle below the price that just
                # failed. Reset only this EOA's entry.
                if give_up_resets_multiplier is None:
                    give_up_resets_multiplier = (
                        await self._should_reset_multiplier_on_give_up(
                            bundler_address)
                    )
                if give_up_resets_multiplier:
                    self.gas_price_percentage_multiplier[bundler_address] = 100
            elif time_diff_sec > 5:
                logging.info(
                    f"user operation: {user_operation.user_operation_hash} "
                    "was not included onchain yet after readding to mempool for no."
                    f"{user_operation.number_of_add_to_mempool_attempts} "
                    "-readding it to the mempool"
                )
                stale_hashes_attempted.append(
                    user_operation.user_operation_hash)
                user_operations_to_readd.append(user_operation)

        if user_operations_to_readd:
            # Parallelize ACROSS senders but stay serial WITHIN each sender.
            # add_user_operation mutates per-sender state behind several
            # awaits (validation, paymaster checks); two concurrent re-adds
            # for the same sender could clobber each other's mempool insert.
            # Different senders touch disjoint state, so they're safe to run
            # concurrently — and that's where the wall-clock win is.
            by_sender: dict[
                str, list[UserOperationV6 | UserOperationV7V8V9]
            ] = defaultdict(list)
            for op in user_operations_to_readd:
                by_sender[op.sender_address].append(op)

            async def readd_chain(
                ops: list[UserOperationV6 | UserOperationV7V8V9],
            ) -> None:
                for op in ops:
                    try:
                        await local_mempool.add_user_operation(op)
                    except (
                        ValidationException,
                        ExecutionException,
                        ValueError,
                    ) as exp:
                        logging.info(
                            "failed readding to the mempool "
                            f"user operation: {op.user_operation_hash} "
                            f" - cause : {str(exp)} "
                        )
                    except Exception:
                        # Unexpected failure (TypeError, KeyError, transport
                        # errors not normalised to ValueError, etc.). Log
                        # and KEEP the op in monitor for the next tick to
                        # retry — don't add to readd_completed. Catching
                        # this also prevents the exception from escaping
                        # the gather and cancelling sibling re-adds.
                        logging.exception(
                            "unexpected error readding user operation: %s",
                            op.user_operation_hash,
                        )
                        continue
                    # Treat both successful re-add and known-failure (caught
                    # above) as "done with this userop this tick" — both
                    # paths fall through to here.
                    readd_completed.add(op.user_operation_hash)

            # return_exceptions=True belt-and-suspenders against a future
            # change to readd_chain leaking an exception; without it, one
            # sender's failure cancels every other sender's coroutine and
            # the completion-tracking below would miss entries.
            await asyncio.gather(
                *(readd_chain(ops) for ops in by_sender.values()),
                return_exceptions=True,
            )

        # Final removal list: unconditional removals (included on-chain
        # or expired) plus stale ops whose re-add attempt actually
        # completed. Stale ops with an unexpected failure stay in monitor
        # for the next tick to retry.
        for user_operation_hash in unconditional_remove:
            del user_operations_to_monitor[user_operation_hash]
        for user_operation_hash in stale_hashes_attempted:
            if user_operation_hash in readd_completed:
                del user_operations_to_monitor[user_operation_hash]

    def update_monitor_status_transation_hash(
        self,
        user_operations: list[UserOperationV7V8V9] | list[UserOperationV6],
        transaction_hash: str,
    ) -> None:
        for user_operation in user_operations:
            user_operation_hash = user_operation.user_operation_hash
            if user_operation_hash in self.user_operations_to_monitor_v9:
                user_operation_to_monitor = self.user_operations_to_monitor_v9[
                    user_operation_hash
                ]
                user_operation_to_monitor.attempted_bundle_transaction_hash = transaction_hash
            elif user_operation_hash in self.user_operations_to_monitor_v8:
                user_operation_to_monitor = self.user_operations_to_monitor_v8[
                    user_operation_hash
                ]
                user_operation_to_monitor.attempted_bundle_transaction_hash = transaction_hash
            elif user_operation_hash in self.user_operations_to_monitor_v7:
                user_operation_to_monitor = self.user_operations_to_monitor_v7[
                    user_operation_hash
                ]
                user_operation_to_monitor.attempted_bundle_transaction_hash = transaction_hash
            elif user_operation_hash in self.user_operations_to_monitor_v6:
                user_operation_to_monitor = self.user_operations_to_monitor_v6[
                    user_operation_hash
                ]
                user_operation_to_monitor.attempted_bundle_transaction_hash = transaction_hash
            else:
                logging.error(
                    f"can't find user operation hash: {user_operation_hash} in "
                    "monitoring list"
                )

    @staticmethod
    def update_included_status(
        mempool_manager: LocalMempoolManagerV6 | LocalMempoolManagerV7 | LocalMempoolManagerV8,
        sender_address: str,
        factory_address: str | None,
        paymaster_address: str | None
    ) -> None:
        mempool_manager.reputation_manager.update_included_status(sender_address)

        if factory_address is not None:
            mempool_manager.reputation_manager.update_included_status(factory_address)

        if paymaster_address is not None:
            mempool_manager.reputation_manager.update_included_status(paymaster_address)

    async def create_bundle_calldata_and_estimate_gas(
        self,
        user_operations: list[UserOperationV6] | list[UserOperationV7V8V9],
        bundler: Address,
        entrypoint: Address,
        highest_verified_at_block: int,
        recursion_depth: int = 0
    ) -> tuple[
            str | None,
            int | None,
            dict[str, str | dict[str, str]] | None,
            list,
    ]:
        recursion_depth = recursion_depth + 1
        if recursion_depth > 100:
            # this shouldn't happen
            logging.error(
                "create_bundle_calldata_and_estimate_gas recursion too deep."
            )
            return None, None, None, []

        user_operations_list = []
        auth_list = []

        if (
            entrypoint == self.local_mempool_manager_v9.entrypoint or
            entrypoint == self.local_mempool_manager_v8.entrypoint or
            entrypoint == self.local_mempool_manager_v7.entrypoint
        ):
            for user_operation in user_operations:
                user_operations_list.append(user_operation.to_list())
                if user_operation.eip7702_auth is not None:
                    auth_list.append(user_operation.eip7702_auth)
            call_data = encode_handleops_calldata_v7v8v9(
                user_operations_list, bundler
            )
        else:
            for user_operation in user_operations:
                user_operations_list.append(user_operation.to_list())
            call_data = encode_handleops_calldata_v6(
                user_operations_list, bundler
            )

        bundle_calldata_init_gas = calculate_bundle_calldata_init_gas(call_data)
        bundle_gas_limit = 0
        # preVerificationGas counts towards the gas limit only for the gas
        # the bundle really burns: on OP-stack chains the L1 data fee part
        # of it is not gas the transaction carries (see
        # GasManager.bundle_gas_for_pre_verification_gas)
        gas_manager = self._gas_manager_for_entrypoint(entrypoint)
        pre_verification_gases = await asyncio.gather(*(
            gas_manager.bundle_gas_for_pre_verification_gas(
                user_operation, entrypoint
            )
            for user_operation in user_operations
        ))
        for user_operation, pre_verification_gas in zip(
            user_operations, pre_verification_gases
        ):
            bundle_gas_limit += (
                user_operation.get_max_gas_without_pre_verification_gas()
                + pre_verification_gas
            )

        bundle_gas_limit += 50_000 + bundle_calldata_init_gas
        if self.chain_id in (5031, 50312):  # Somnia
            bundle_gas_limit += 200_000 * len(user_operations)
        # EIP-7623/7976: a transaction below its calldata floor is invalid
        bundle_gas_limit = calldata_floor.bundle_gas_limit(
            bundle_gas_limit, bytes.fromhex(call_data[2:])
        )

        if eip8037.enabled and bundle_gas_limit > eip8037.TX_GAS_LIMIT_CAP:
            # Packing keeps bundles within the cap, so this means its
            # estimate undershot the encoded calldata. Never send a bundle
            # above the cap, its excess would fund a state-gas reservoir
            # paid by the bundler (see gas/eip8037.py): shed the last
            # operation and retry; it is reconsidered on the next tick.
            # Returning nothing would re-select the same set every tick.
            dropped = user_operations.pop()
            logging.warning(
                "bundle gas %s exceeds the EIP-8037 cap %s; retrying "
                "without the last operation %s",
                bundle_gas_limit, eip8037.TX_GAS_LIMIT_CAP,
                dropped.user_operation_hash,
            )
            if len(user_operations) == 0:
                return None, None, None, []
            return await self.create_bundle_calldata_and_estimate_gas(
                user_operations,
                bundler,
                entrypoint,
                highest_verified_at_block,
                recursion_depth
            )

        # arbitrum One or arbitrum sepolia
        if self.chain_id == 42161 or self.chain_id == 421614:
            # see EntryPointMinBlockArb.sol
            entrypoint_proxy_bytecode = (
                "0x60806040525f606490505f8173ffffffffffffffffffffffffffffffffffffffff1663a3b1b31d6040518163ffffffff1660e01b8152600401602060405180830381865afa158015610053573d5f5f3e3d5ffd5b505050506040513d601f19601f820116820180604052508101906100779190610145565b90507f" +
                encode(["uint256"], [highest_verified_at_block]).hex() +
                "81116100db576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004016100d2906101f0565b60405180910390fd5b5f54365f5f375f5f365f5f73" +
                entrypoint[2:] +
                "5af13d5f5f3e8061010a573d5ffd5b3d5ff35b5f5ffd5b5f819050919050565b61012481610112565b811461012e575f5ffd5b50565b5f8151905061013f8161011b565b92915050565b5f6020828403121561015a5761015961010e565b5b5f61016784828501610131565b91505092915050565b5f82825260208201905092915050565b7f63757272656e7420626c6f636b206e756d626572206973206e6f7420686967685f8201527f6572207468616e206d696e426c6f636b00000000000000000000000000000000602082015250565b5f6101da603083610170565b91506101e582610180565b604082019050919050565b5f6020820190508181035f830152610207816101ce565b905091905056fea26469706673582212203f0075342353e05c77d3964f8059b9897f8732d9d5cd788f29c3222dc5c46f6264736f6c634300081f0033"
            )
        else:
            # see EntryPointMinBlock.sol
            entrypoint_proxy_bytecode = (
                "0x60806040527f" +
                encode(["uint256"], [highest_verified_at_block]).hex() +
                "4311610066576040517f08c379a000000000000000000000000000000000000000000000000000000000815260040161005d90610119565b60405180910390fd5b5f54365f5f375f5f365f5f73" +
                entrypoint[2:] +
                "5af13d5f5f3e80610095573d5ffd5b3d5ff35b5f82825260208201905092915050565b7f63757272656e7420626c6f636b206e756d626572206973206e6f7420686967685f8201527f6572207468616e206d696e426c6f636b00000000000000000000000000000000602082015250565b5f610103603083610099565b915061010e826100a9565b604082019050919050565b5f6020820190508181035f830152610130816100f7565b905091905056fea2646970667358221220fdaf8cdf14134724b4c557e94fe297425c83ef6bba7e4741a52b5f093f2324b464736f6c634300081b0033"
            )
        params = {
            "from": bundler,
            # a random address for the entrypoint proxy override
            "to": "0xb01c6Ffdd1cb32c1007438D429cC070d129396D4",
            "data": call_data,
        }
        # the gas the transaction will carry (see bundle_pre_check_gas):
        # without it the call runs with the node's default call gas, which
        # hides a bundle gas limit that is too low for the EntryPoint ("AA95
        # out of gas") and, with --eip8037, state creation the real bundle
        # has to pay for
        params["gas"] = hex(
            self.bundle_pre_check_gas(bundle_gas_limit, call_data))
        if (len(auth_list) > 0):
            params["authorizationList"] = auth_list

        if entrypoint == self.local_mempool_manager_v9.entrypoint:
            overrides = {
                "0xb01c6Ffdd1cb32c1007438D429cC070d129396D4": {
                    "code": entrypoint_proxy_bytecode
                },
                entrypoint: {
                    # EntryPointV9Reentrant
                    # Entrypoint v9 only allows eoa for nonReentrant
                    # We rely on the entrypoint proxy calling the entrypoint contract
                    # so we disable the eoa check
                    "code": self.entrypoint_v9_reentrant
                }
            }
        else:
            overrides = {
                "0xb01c6Ffdd1cb32c1007438D429cC070d129396D4": {
                    "code": entrypoint_proxy_bytecode
                }
            }

        result = await send_rpc_request_to_eth_client(
            self.ethereum_node_urls,
            "eth_call",
            [
                params,
                "pending",
                overrides
            ]
        )

        if "result" in result:
            merged_storage_map = None
            if self.conditional_rpc is not None:
                senders_root_hashs_operations = list()
                merged_storage_map = dict()
                for user_operation in user_operations:
                    if user_operation.storage_map is not None:
                        merged_storage_map |= user_operation.storage_map
                    senders_root_hashs_operations.append(
                        send_rpc_request_to_eth_client(
                            self.ethereum_node_urls,
                            "eth_getProof",
                            [user_operation.sender_address, [], "latest"],
                            None, "result"
                        )
                    )
                senders_root_hashes = await asyncio.gather(
                        *senders_root_hashs_operations)

                for user_operation, root_hash_result in zip(
                    user_operations, senders_root_hashes
                ):
                    merged_storage_map[
                        user_operation.sender_address
                    ] = root_hash_result["result"]["storageHash"]
            return call_data, bundle_gas_limit, merged_storage_map, auth_list
        # the bundler performs the third validation of the entire UserOperations
        # bundle. If any of the UserOperations fail validation,
        # the bundler drops them, and updates their reputation,
        # as described in ERC-7562 in detail.
        elif "error" in result:
            if "message" in result["error"] and (
                "current block number is not higher than minBlock" in
                result["error"]["message"]
            ):
                # reattempt to estimate gas if current node is lagging
                # as we can't assume that the bundler is connected to the same
                # node during validation and bundle gas estimation
                logging.debug(
                    "reattempt to estimate gas because of a lagging node."
                    f"current node latest block is less than: {highest_verified_at_block}."
                )
                return await self.create_bundle_calldata_and_estimate_gas(
                    user_operations,
                    bundler,
                    entrypoint,
                    highest_verified_at_block,
                    recursion_depth
                )

            if "data" in result["error"]:
                error_data = result["error"]["data"]
                selector = error_data[:10]
                error_params = error_data[10:]
                if selector == FailedOp.SELECTOR:
                    (
                        operation_index,
                        reason,
                    ) = decode_failed_op_event(error_params)
                elif selector == FailedOpWithRevert.SELECTOR:
                    operation_index, reason, inner = decode_failed_op_with_revert_event(
                        error_params
                    )
                    reason += str(inner)
                else:
                    logging.error(
                        "Unexpected error during gas estimation for bundle." +
                        "Dropping all user operations."
                        + str(result["error"])
                    )
                    return None, None, None, []

                user_operation = user_operations[operation_index]
                if user_operation.number_of_add_to_mempool_attempts > 1:
                    logging.warning(
                        "Not banning a useroperation that failed third validation "
                        "after the first bundle attempt."
                        f"useroperation: {user_operation.user_operation_hash}"
                    )
                else:
                    self.user_operations_to_ban[
                        user_operation.user_operation_hash
                    ] = (user_operation, reason, entrypoint)

                logging.debug(
                    "Dropping user operation that failed third validation."
                    f"useroperation: {user_operation.user_operation_hash}."
                    f"reason: {reason}"
                )
                del user_operations[operation_index]
                if len(user_operations) > 0:
                    return await self.create_bundle_calldata_and_estimate_gas(
                        user_operations,
                        bundler,
                        entrypoint,
                        highest_verified_at_block,
                        recursion_depth
                    )
                else:
                    logging.info("No useroperations to bundle")
                    return None, None, None, []

        logging.error(
            "Unexpected error during gas estimation for bundle." +
            "Dropping all user operations."
            + str(result["error"])
        )
        return None, None, None, []

    def _gas_manager_for_entrypoint(self, entrypoint: Address):
        for mempool_manager in (
            self.local_mempool_manager_v9,
            self.local_mempool_manager_v8,
            self.local_mempool_manager_v7,
        ):
            if entrypoint == mempool_manager.entrypoint:
                return mempool_manager.user_operation_handler.gas_manager
        return self.local_mempool_manager_v6.user_operation_handler.gas_manager

    def bundle_transaction_gas(self, bundle_gas_limit: int) -> int:
        """Gas the bundle transaction carries: the bundle gas limit times the
        estimation multiplier (at least 1.5 on Somnia), clamped to 2**24 with
        --eip8037 so the headroom never funds a state-gas reservoir. The
        multiplier is headroom on top of the bundle gas limit, which packing
        keeps within 2**24 on its own; near the cap it is cut short."""
        multiplier = self.bundle_gas_estimation_multiplier
        if self.chain_id in (5031, 50312):
            multiplier = max(multiplier, 1.5)
        gas = math.ceil(bundle_gas_limit * multiplier)
        if eip8037.enabled:
            gas = min(gas, eip8037.TX_GAS_LIMIT_CAP)
        return gas

    def bundle_pre_check_gas(self, bundle_gas_limit: int, call_data: str) -> int:
        """Gas of the pre-send eth_call, which reaches the EntryPoint through
        the min-block proxy instead of calling it directly as the bundle
        transaction does. The proxy forwards all but 1/64 of its gas
        (EIP-150) after copying the calldata to memory, so the call carries
        64/63 of the transaction gas plus what the proxy itself uses: the
        EntryPoint then has at least the gas the transaction gives it. Only
        the simulation is compensated, the transaction keeps
        bundle_transaction_gas. With --eip8037 it stays within 2**24, as gas
        above that would fund a state-gas reservoir the bundle doesn't
        have."""
        words = (len(call_data) // 2 + 31) // 32
        proxy_gas = (
            PRE_CHECK_PROXY_GAS
            + 6 * words + words * words // 512  # calldatacopy and its memory
        )
        gas = (
            -(-self.bundle_transaction_gas(bundle_gas_limit) * 64 // 63)
            + proxy_gas
        )
        if eip8037.enabled:
            gas = min(gas, eip8037.TX_GAS_LIMIT_CAP)
        return gas

    async def handle_useroperation_banning(
        self,
        user_operation: UserOperationV6 | UserOperationV7V8V9,
        reason: str,
        entrypoint: Address
    ):
        if "AA25 invalid account nonce" == reason:
            logging.debug(
                "Not banning a useroperation for invalid nonce."
                f"useroperation: {user_operation.user_operation_hash}"
            )
            return
        if reason.startswith("AA95"):
            # "AA95 out of gas" is the EntryPoint finding less gas left
            # than the operation's limits need: it is about the gas the
            # bundle gave handleOps (a bundle packed close to the
            # --eip8037 cap, the pre-check proxy's 1/64), never about the
            # operation, which stays in the mempool for the next bundle
            logging.warning(
                "Not banning a useroperation the bundle ran out of gas for."
                f"useroperation: {user_operation.user_operation_hash}"
            )
            return

        if entrypoint == self.local_mempool_manager_v9.entrypoint:
            mempool_manager = self.local_mempool_manager_v9
        elif entrypoint == self.local_mempool_manager_v8.entrypoint:
            mempool_manager = self.local_mempool_manager_v8
        elif entrypoint == self.local_mempool_manager_v7.entrypoint:
            mempool_manager = self.local_mempool_manager_v7
        else:
            mempool_manager = self.local_mempool_manager_v6

        # check if userop was already executed if userop caused bundle
        # gas estimation to fail
        if user_operation.validated_at_block_hex is not None:
            earliest_block = user_operation.validated_at_block_hex
        else:
            raise ValueError(
                "useroperation without validated_at_block_hex")

        logs_res = await get_user_operation_logs_for_block_range(
            self.ethereum_node_eth_get_logs_urls,
            user_operation.user_operation_hash,
            entrypoint,
            earliest_block,
            "latest"
        )

        # if there is a UserOperationEvent for the user_operation_hash,
        # that means userop was already executed
        if logs_res is not None:
            logging.warning(
                "Not banning a useroperation that was already included."
                f"useroperation: {user_operation.user_operation_hash}"
            )
            return
        if entrypoint == self.local_mempool_manager_v9.entrypoint:
            mempool_manager = self.local_mempool_manager_v9
        elif entrypoint == self.local_mempool_manager_v8.entrypoint:
            mempool_manager = self.local_mempool_manager_v8
        elif entrypoint == self.local_mempool_manager_v7.entrypoint:
            mempool_manager = self.local_mempool_manager_v7
        else:
            assert self.local_mempool_manager_v6 is not None
            mempool_manager = self.local_mempool_manager_v6
        entity_to_ban = None
        if "AA3" in reason:
            (
                _, _, stake, unstake_delay_sec, _
            ) = await get_deposit_info(
                user_operation.sender_address,
                entrypoint,
                self.ethereum_node_urls
            )
            is_sender_staked = mempool_manager.is_staked(
                stake, unstake_delay_sec)
            if is_sender_staked or user_operation.paymaster_address_lowercase is None:
                entity_to_ban = user_operation.sender_address
                reason_to_ban = (
                    "Ban the sender if AA3 and "
                    "(sender is staked or paymaster is None)"
                )
            else:
                entity_to_ban = user_operation.paymaster_address_lowercase
                reason_to_ban = (
                    "Ban the paymaster if AA3 and "
                    "(sender is not staked and paymaster is not None)"
                )
        elif "AA2" in reason:
            if user_operation.factory_address_lowercase is not None:
                (
                    _, _, stake, unstake_delay_sec, _
                ) = await get_deposit_info(
                    user_operation.factory_address_lowercase,
                    entrypoint,
                    self.ethereum_node_urls
                )

                is_factory_staked = mempool_manager.is_staked(
                    stake, unstake_delay_sec)
                if is_factory_staked:
                    entity_to_ban = user_operation.factory_address_lowercase
                    reason_to_ban = (
                        "Ban the factory if AA2 and "
                        "factory is staked"
                    )
                else:
                    entity_to_ban = user_operation.sender_address
                    reason_to_ban = (
                        "Ban the sender if AA2 and  "
                        "factory is not staked"
                    )

            else:
                entity_to_ban = user_operation.sender_address
                reason_to_ban = (
                    "Ban the sender if AA2 and "
                    "factory is None"
                )
        elif (
            "AA1" in reason
            and user_operation.factory_address_lowercase is not None
        ):
            entity_to_ban = user_operation.factory_address_lowercase
            reason_to_ban = "Ban the factory if AA1"
        else:
            logging.error(
                "FailedOp during bundle gas estimation with unexpected error."
                f"with error: {reason}"
            )
            reason_to_ban = None
        if entity_to_ban is not None:
            logging.debug(
                f"banning {entity_to_ban} that caused bundle crash - "
                f"reason to ban:{reason_to_ban} - error: {reason}"
            )
            mempool_manager.reputation_manager.ban_entity(entity_to_ban)


def calculate_bundle_calldata_init_gas(bundle_call_data: str) -> int:
    bundle_call_data_bytes = bytes.fromhex(bundle_call_data[2:])
    zero_byte = 4
    non_zero_byte = 16

    packed_length = len(bundle_call_data_bytes)
    zero_byte_count = bundle_call_data_bytes.count(b"\x00")
    non_zero_byte_count = packed_length - zero_byte_count
    call_data_cost = (
        zero_byte_count * zero_byte + non_zero_byte_count * non_zero_byte
    )

    return 21000 + call_data_cost
