from abc import ABC, abstractmethod
import asyncio
import logging
import math
from typing import Generic, Any
from functools import cache

from eth_abi import encode, decode
from eth_utils import keccak

from voltaire_bundler.custom_types import Address
from voltaire_bundler.gas import calldata_floor, eip8037
from voltaire_bundler.gas.eip7702_auth_gas import Eip7702AuthGas
from voltaire_bundler.gas.gas_price_cache import GasPriceCache
from voltaire_bundler.user_operation.models import UserOperationType
from voltaire_bundler.bundle.exceptions import \
    ValidationException, ValidationExceptionCode
from voltaire_bundler.utils.eth_client_utils import \
    encode_handleops_calldata_v7v8v9, send_rpc_request_to_eth_client


def _min_accepting_tolerance(effective_fee: int, block_max_fee: int) -> int:
    """Smallest integer tolerance % for which ``effective_fee`` passes the
    gas-fee check ``effective_fee >= ceil(block_max_fee * (1 - t/100))``.
    Used only for the operator-facing debug recommendation on rejection."""
    if block_max_fee <= 0:
        return 0
    # Evaluate the check's own formula for each candidate rather than
    # inverting it in closed form: float rounding in ``1 - t/100`` makes
    # an algebraic inversion off-by-one near exact percentages, while
    # this scan is minimal-by-construction and runs only on the (rare)
    # rejection path — at most 100 cheap iterations.
    for t in range(0, 100):
        if effective_fee >= math.ceil(block_max_fee * (1 - t / 100)):
            return t
    return 100


# OP-stack chains whose L1 data fee is estimated into preVerificationGas.
# The fee is charged by the chain on top of gasLimit * gasPrice, it is not
# gas the transaction has to carry (unlike Arbitrum, where the L1 component
# is part of the transaction's gas limit).
OP_STACK_CHAIN_IDS = frozenset({
    10,        # op mainnet
    11155420,  # op sepolia
    8453,      # base
    84532,     # base sepolia
    480,       # world chain
    4801,      # world chain sepolia
})


class GasManager(ABC, Generic[UserOperationType]):
    ethereum_node_urls: list[str]
    chain_id: int
    bundler_address: Address
    is_legacy_mode: bool
    estimate_gas_with_override_enabled: bool
    max_verification_gas: int
    max_call_data_gas: int
    entrypoint_code_override: str
    gas_price_cache: GasPriceCache
    # Per-class EIP-7702 authorization gas table; None when --eip7702 is
    # off (7702 ops are then rejected before any gas work) or for v0.6.
    eip7702_auth_gas: Eip7702AuthGas | None = None

    async def verify_gas_fees_and_get_price(
        self, user_operation: UserOperationType,
        enforce_gas_price_tolerance: int
    ):
        # When tolerance is 100% the validation below is a no-op; skip
        # touching the cache so operators running with the gas check
        # disabled never depend on it being populated.
        if enforce_gas_price_tolerance >= 100:
            return

        max_fee_per_gas = user_operation.max_fee_per_gas
        max_priority_fee_per_gas = user_operation.max_priority_fee_per_gas

        # Read the cached gas-price snapshot instead of issuing fresh
        # eth_gasPrice / eth_maxPriorityFeePerGas calls per userop. In
        # background mode the snapshot is refreshed by GasPriceCache.run()
        # on a fixed interval and this read never touches the network; in
        # lazy mode it fetches only when the cached value is older than
        # that interval (one shared fetch per burst of userops).
        snapshot = await self.gas_price_cache.get_snapshot()
        block_max_fee_per_gas = snapshot.max_fee_per_gas
        block_max_fee_per_gas_with_tolerance = math.ceil(
            block_max_fee_per_gas * (1 - (enforce_gas_price_tolerance / 100))
        )
        block_max_fee_per_gas_with_tolerance_hex = hex(
            block_max_fee_per_gas_with_tolerance
        )

        if (
            self.is_legacy_mode or
            self.chain_id == 999 or self.chain_id == 998 or  # HyperEVM
            self.chain_id == 42161 or self.chain_id == 421614  # Arbitrum
        ):
            if self.is_legacy_mode:
                block_max_priority_fee_per_gas = block_max_fee_per_gas
            else:  # HyperEVM or Arbitrum
                block_max_priority_fee_per_gas = 0
            if max_fee_per_gas < block_max_fee_per_gas_with_tolerance:
                logging.debug(
                    "gas-fee rejection on chain %s: maxFeePerGas=%s < "
                    "min=%s (node gas price %s, tolerance %s%%); a "
                    "tolerance of at least %s%% "
                    "(--enforce_gas_price_tolerance) would have accepted "
                    "this userop",
                    self.chain_id, hex(max_fee_per_gas),
                    block_max_fee_per_gas_with_tolerance_hex,
                    hex(block_max_fee_per_gas), enforce_gas_price_tolerance,
                    _min_accepting_tolerance(
                        max_fee_per_gas, block_max_fee_per_gas,
                    ),
                )
                raise ValidationException(
                    ValidationExceptionCode.InvalidFields,
                    "maxFeePerGas is too low. it should be minimum : " +
                    f"{block_max_fee_per_gas_with_tolerance_hex}",
                )
        else:
            # On non-legacy non-HyperEVM/Arbitrum chains the cache always
            # populates the priority fee, so the snapshot value is non-None.
            assert snapshot.max_priority_fee_per_gas is not None
            block_max_priority_fee_per_gas = snapshot.max_priority_fee_per_gas

            # max priority fee per gas can't be higher than max fee per gas
            if block_max_priority_fee_per_gas > block_max_fee_per_gas:
                block_max_priority_fee_per_gas = block_max_fee_per_gas

            estimated_base_fee = max(
                block_max_fee_per_gas - block_max_priority_fee_per_gas, 1
            )

            # The node's tip quote is not always what the chain needs:
            # some nodes return a configured suggestion well above what
            # blocks actually take (OP Mainnet: 0.001 gwei quoted,
            # 0.000001 gwei paid, on a base fee of the same order), and
            # holding userops to it rejects ones priced at the market.
            # Where recent blocks paid less (eth_feeHistory, the
            # conservative percentile), require the base fee plus that
            # lower tip instead. The bundle sender bids the same lower
            # tip first, so a userop accepted here still covers the
            # bundle tx it goes into. Never raises the requirement: a
            # higher eth_feeHistory tip is only recommended, through
            # voltaire_feesPerGas, not enforced.
            fee_history_tip = await self.gas_price_cache.fee_history_tips.get()
            if (
                fee_history_tip is not None
                and fee_history_tip.conservative_tip is not None
                and fee_history_tip.conservative_tip
                < block_max_priority_fee_per_gas
            ):
                block_max_fee_per_gas = (
                    estimated_base_fee + fee_history_tip.conservative_tip
                )
                block_max_fee_per_gas_with_tolerance = math.ceil(
                    block_max_fee_per_gas
                    * (1 - (enforce_gas_price_tolerance / 100))
                )
                block_max_fee_per_gas_with_tolerance_hex = hex(
                    block_max_fee_per_gas_with_tolerance
                )

            if max_fee_per_gas < estimated_base_fee:
                logging.debug(
                    "gas-fee rejection on chain %s: maxFeePerGas=%s is "
                    "below the estimated base fee %s itself — no "
                    "--enforce_gas_price_tolerance value helps here (the "
                    "sender must raise maxFeePerGas; only tolerance >= "
                    "100 would bypass, by disabling the check entirely)",
                    self.chain_id, hex(max_fee_per_gas),
                    hex(estimated_base_fee),
                )
                raise ValidationException(
                    ValidationExceptionCode.InvalidFields,
                    "maxFeePerGas is too low." +
                    "it should be minimum the estimated base fee: " +
                    f"{hex(estimated_base_fee)}",
                )
            effective_fee = min(
                max_fee_per_gas,
                estimated_base_fee + max_priority_fee_per_gas,
            )
            if effective_fee < block_max_fee_per_gas_with_tolerance:
                logging.debug(
                    "gas-fee rejection on chain %s: min(maxFeePerGas=%s, "
                    "estimatedBaseFee=%s + maxPriorityFeePerGas=%s) = %s "
                    "< min=%s (required gas price %s, tolerance %s%%); a "
                    "tolerance of at least %s%% "
                    "(--enforce_gas_price_tolerance) would have accepted "
                    "this userop",
                    self.chain_id, hex(max_fee_per_gas),
                    hex(estimated_base_fee), hex(max_priority_fee_per_gas),
                    hex(effective_fee),
                    block_max_fee_per_gas_with_tolerance_hex,
                    hex(block_max_fee_per_gas), enforce_gas_price_tolerance,
                    _min_accepting_tolerance(
                        effective_fee, block_max_fee_per_gas,
                    ),
                )
                raise ValidationException(
                    ValidationExceptionCode.InvalidFields,
                    "maxFeePerGas and (maxPriorityFeePerGas + estimated basefee) " +
                    f"should be equal or higher than : {block_max_fee_per_gas_with_tolerance_hex}",
                )

    async def verify_preverification_gas_and_verification_gas_limit(
        self,
        user_operation: UserOperationType,
        entrypoint: str,
        enforce_pre_verification_gas_tolerance: int = 0,
    ) -> None:
        # Tolerance >= 100 disables the check entirely, so skip the
        # expected-PVG lookup too — on OP-stack and Arbitrum chains it
        # costs a live gas-oracle eth_call per userop. Mirrors the
        # early-out in verify_gas_fees_and_get_price.
        if enforce_pre_verification_gas_tolerance < 100:
            expected_preverification_gas = await self.get_preverification_gas(
                user_operation,
                entrypoint,
            )

            min_preverification_gas = math.ceil(
                expected_preverification_gas
                * (1 - (enforce_pre_verification_gas_tolerance / 100))
            )

            if user_operation.pre_verification_gas < min_preverification_gas:
                raise ValidationException(
                    ValidationExceptionCode.InvalidFields,
                    "preVerificationGas is too low. " +
                    f"it should be minimum : {hex(min_preverification_gas)}",
                )

        if user_operation.verification_gas_limit > self.max_verification_gas:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "verificationGasLimit is too high." +
                f"it should be maximum : {hex(self.max_verification_gas)}",
            )

    async def get_preverification_gas(
        self,
        user_operation: UserOperationType,
        entrypoint: str,
        latest_block_number_hex: str = "latest",
        preverification_gas_percentage_coefficient: int = 100,
        preverification_gas_addition_constant: int = 0,
    ) -> int:
        base_preverification_gas = self.calc_base_preverification_gas(
            user_operation
        )
        l1_gas = 0

        user_operations_list = [user_operation.to_list()]
        user_op = user_operations_list[0]
        if len(user_op) != 11:  # for now, only estimate l1 gas for ep0.7 and ep0.8
            try:
                # currently most bundles contains a singler useroperations
                # so l1 fees is calculated for the full handleops transaction
                # set random values for gas limits and gas prices for accurate gas estimation
                if user_op[4] == (0).to_bytes(32):
                    user_op[4] = (0xab8621df9b).to_bytes(16) + (0xa51448df8c).to_bytes(16)
                if user_op[5] == 0:
                    user_op[5] = 0xa8d2755f7a
                if user_op[6] == (0).to_bytes(32):
                    user_op[6] = (0xa4f91cbf5f).to_bytes(16) + (0xa76e216f4b).to_bytes(16)
                handleops_calldata = encode_handleops_calldata_v7v8v9(
                    user_operations_list, self.bundler_address
                )

                # op chains (optimism, optimism sepolia, base, world chain)
                if self.chain_id in OP_STACK_CHAIN_IDS:
                    l1_gas = await self.calc_l1_gas_estimate_optimism(
                        handleops_calldata,
                        latest_block_number_hex
                    )
                # arbitrum One or arbitrum sepolia
                if self.chain_id == 42161 or self.chain_id == 421614:
                    is_init: bool = user_operation.nonce == 0
                    l1_gas = await self.calc_l1_gas_estimate_arbitrum(
                        handleops_calldata,
                        entrypoint,
                        is_init,
                        latest_block_number_hex
                    )
            except Exception as excp:
                logging.error(
                    f"L1 gas estimation failed.error: {str(excp)}."
                    f"useroperation hash: {user_operation.user_operation_hash}"
                )

        # gas the bundle really uses for the operation; the L1 data fee
        # of a rollup is not (it is a fee charged in gas units)
        gas_used_preverification_gas = (
            await self._gas_used_preverification_gas(
                user_operation, entrypoint, base_preverification_gas
            )
        )
        calculated_preverification_gas = (
            gas_used_preverification_gas + l1_gas
            + calldata_floor.pre_verification_gas_top_up(
                self.packed_for_preverification_gas(user_operation),
                gas_used_preverification_gas,
                self.execution_gas_limit(user_operation),
            )
        )

        adjusted_preverification_gas = math.ceil(
            (
                calculated_preverification_gas
                * preverification_gas_percentage_coefficient
                / 100
            )
            + preverification_gas_addition_constant
        )

        return adjusted_preverification_gas

    async def _gas_used_preverification_gas(
        self,
        user_operation: UserOperationType,
        entrypoint: str,
        base_preverification_gas: int | None = None,
    ) -> int:
        """The part of preVerificationGas the bundle transaction really
        burns for the operation: its share of the intrinsic/calldata gas
        and the EntryPoint overhead, its EIP-7702 tuple and the
        zero-deposit refund. Excludes a rollup's L1 data fee."""
        if base_preverification_gas is None:
            base_preverification_gas = self.calc_base_preverification_gas(
                user_operation
            )
        return (
            base_preverification_gas
            + await self._eip7702_authorization_gas(user_operation)
            + await self._zero_deposit_refund_gas(user_operation, entrypoint)
        )

    async def bundle_gas_for_pre_verification_gas(
        self, user_operation: UserOperationType, entrypoint: str
    ) -> int:
        """What the operation's preVerificationGas adds to the gas limit of
        the bundle transaction.

        Everywhere but the OP stack that is the preVerificationGas itself.
        On OP-stack chains most of it is the L1 data fee converted to L2
        gas units (l1_fee / l2_gas_price), which the chain charges on top
        of the transaction's gas and which the transaction doesn't have to
        carry. When the L2 gas price is tiny against the L1 fee (op sepolia:
        ~0.001 gwei) that conversion reaches tens of millions of gas, and a
        bundle carrying it is above the block gas limit and the EIP-7825
        transaction gas cap, so no node accepts it. Only the gas the
        operation really uses is carried there."""
        pre_verification_gas = user_operation.pre_verification_gas
        if self.chain_id not in OP_STACK_CHAIN_IDS:
            return pre_verification_gas
        return min(
            pre_verification_gas,
            await self._gas_used_preverification_gas(
                user_operation, entrypoint
            ),
        )

    async def _zero_deposit_refund_gas(
        self, user_operation: UserOperationType, entrypoint: str
    ) -> int:
        """EIP-8037 state gas of the refund that re-creates a self-paying
        sender's EntryPoint deposit slot (eip8037.ZERO_DEPOSIT_REFUND_GAS).

        A sender with a zero deposit has the slot created by the prefund it
        sends during validation and cleared again when the EntryPoint takes
        the prefund, which the chain refills; the refund in _postExecution
        then re-creates it after the EntryPoint has measured actualGas, so
        the user isn't charged and the bundler pays. With a paymaster the
        refund goes to the paymaster's deposit, which already covered the
        prefund. Charged at estimation and checked at submission through
        get_preverification_gas; a sender that can't be read is priced as
        zero-deposit. 0 unless --eip8037."""
        if (
            not eip8037.enabled
            or user_operation.paymaster_address_lowercase is not None
        ):
            return 0
        deposit = await self._sender_deposit(
            user_operation.sender_address, entrypoint
        )
        if deposit is None or deposit == 0:
            return eip8037.ZERO_DEPOSIT_REFUND_GAS
        return 0

    async def _sender_deposit(
        self, sender: str, entrypoint: str
    ) -> int | None:
        """The sender's EntryPoint deposit at the latest block, None if
        the read failed."""
        function_selector = "0x70a08231"  # balanceOf
        call_data = function_selector + encode(["address"], [sender]).hex()
        try:
            result = await send_rpc_request_to_eth_client(
                self.ethereum_node_urls, "eth_call",
                [{"to": entrypoint, "data": call_data}, "latest"],
                None, "result",
            )
            if "result" not in result:
                raise ValueError(str(result.get("error")))
            value = result["result"]
            return int(value, 16) if value not in ("0x", "") else 0
        except Exception as excp:
            logging.warning(
                "reading the EntryPoint deposit of %s failed (%s); pricing "
                "the zero-deposit refund into preVerificationGas",
                sender, excp,
            )
            return None

    async def _eip7702_authorization_gas(
        self, user_operation: UserOperationType
    ) -> int:
        """Intrinsic cost of the operation's EIP-7702 tuple, which nothing
        inside the EVM can measure; charged in preVerificationGas so both
        the estimate and the submit-time check carry it (see
        eip7702_auth_gas.py). 0 for operations without a tuple."""
        if (
            user_operation.eip7702_auth is None
            or self.eip7702_auth_gas is None
        ):
            return 0
        state = user_operation.eip7702_account_state
        if state is None:
            state = await self.eip7702_auth_gas.account_state(
                user_operation.sender_address
            )
            # leave it for the authorization check that follows a submit,
            # so the sender is read once per request
            user_operation.eip7702_account_state = state
        return self.eip7702_auth_gas.cost_for(state)

    async def calc_l1_gas_estimate_optimism(
        self,
        handleops_calldata: str,
        block_number_hex: str,
    ) -> int:
        optimism_gas_oracle_contract_address = (
            "0x420000000000000000000000000000000000000F"
        )

        function_selector = "0x49948e0e"  # getL1Fee
        params = encode(
            ["bytes"],
            [bytes.fromhex(handleops_calldata[2:])]
        )

        call_data = function_selector + params.hex()

        params = [
            {
                "from": self.bundler_address,
                "to": optimism_gas_oracle_contract_address,
                "data": call_data,
            },
            block_number_hex,
        ]

        # Run the OP gas-oracle eth_call in parallel with a cached gas-price
        # read. In background mode the cache read returns immediately; in
        # lazy mode it may fetch once if the cached value is stale, which
        # overlaps with the eth_call here (see GasPriceCache.get_snapshot).
        result, snapshot = await asyncio.gather(
            send_rpc_request_to_eth_client(
                self.ethereum_node_urls, "eth_call", params, None, "result"
            ),
            self.gas_price_cache.get_snapshot(),
        )
        block_max_fee_per_gas = snapshot.max_fee_per_gas

        l1_fee = decode(["uint256"], bytes.fromhex(result["result"][2:]))[0]
        gas_estimate_for_l1 = math.ceil(l1_fee / block_max_fee_per_gas)

        return gas_estimate_for_l1

    async def calc_l1_gas_estimate_arbitrum(
        self,
        handleops_calldata: str,
        entrypoint: str,
        is_init: bool,
        block_number_hex: str,
    ) -> int:
        arbitrum_nodeInterface_address = (
            "0x00000000000000000000000000000000000000C8"
        )
        function_selector = "0x77d488a2"  # gasEstimateL1Component
        encoded_calldata = encode(
            ["address", "bool", "bytes"],  # to  # contractCreation  # data
            [entrypoint, is_init, bytes.fromhex(handleops_calldata[2:])],
        )

        call_data = function_selector + encoded_calldata.hex()

        params = [
            {
                "from": self.bundler_address,
                "to": arbitrum_nodeInterface_address,
                "data": call_data,
            },
            block_number_hex,
        ]

        result = await send_rpc_request_to_eth_client(
            self.ethereum_node_urls, "eth_call", params, None, "result"
        )

        raw_gas_results = result["result"]
        decoded_results = decode(
            [
                "uint64",  # gasEstimateForL1
                "uint256",  # baseFee
                "uint256",  # l1BaseFeeEstimate
            ],
            bytes.fromhex(raw_gas_results[2:]),
        )

        gas_estimate_for_l1 = decoded_results[0]

        return gas_estimate_for_l1

    @abstractmethod
    def calc_base_preverification_gas(self, user_operation: UserOperationType) -> int:
        pass

    @abstractmethod
    def packed_for_preverification_gas(
        self, user_operation: UserOperationType
    ) -> bytes:
        pass

    @abstractmethod
    def execution_gas_limit(self, user_operation: UserOperationType) -> int:
        pass

    @abstractmethod
    async def simulate_handle_op_mod(
        self,
        user_operation: UserOperationType,
        entrypoint: str,
        min_gas: int,
        max_gas: int,
        is_continious: bool,
        is_check_once: bool,
        state_override_set_dict: dict[str, Any],
        block_number_hex: str = "latest",
    ) -> tuple[str, list[int | bytes]]:
        pass

    # Validation failures that mean the verificationGasLimit under test was
    # too small, as opposed to the operation being invalid: the factory or
    # the account ran out of gas (AA13/AA23), the account silently failed
    # to pay its prefund because the deposit transfer ran out of gas inside
    # validateUserOp (AA21 - SimpleAccount-style accounts ignore the
    # transfer's success flag), or the EntryPoint's own over-limit checks
    # fired (AA26 on v0.7+, AA40/AA41 on v0.6). The estimate itself already
    # passed under max_verification_gas, so anything else is unexpected and
    # fails the estimation as before.
    VERIFICATION_GAS_SHORTFALL_CODES = (
        "AA13", "AA21", "AA23", "AA26", "AA40", "AA41"
    )
    # Bounds for the (rare) shortfall path, so one estimation can never
    # turn into an unbounded stream of eth_calls: up to 4 doublings (x16
    # the estimate, capped at max_verification_gas) and 3 bisection rounds.
    VERIFICATION_GAS_MAX_DOUBLINGS = 4
    VERIFICATION_GAS_BISECTION_ROUNDS = 3
    # Most continuation calls one callGasLimit search may make. Each
    # continuation that progresses runs at least one probe at
    # min + (max - min) / 5, so the interval shrinks by a fifth or more per
    # call: from 2**24 down to one unit is about 75 calls, and the 10%
    # tolerance stops the search long before. Twice that, for safety.
    MAX_CALL_GAS_SEARCH_CONTINUATIONS = 150
    # The verify pass costs one eth_call per estimate, so it runs only with
    # --eip8037: chains whose gas accounting refills state-creation gas into
    # the frame that undid the creation (EIP-8037, Glamsterdam) are the only
    # thing that makes a gasleft() measurement of validation untrustworthy
    # as a limit.

    async def verify_verification_gas_limit(
        self,
        user_operation: UserOperationType,
        entrypoint: str,
        state_override_set_dict: dict[str, Any],
        verification_gas_limit: int,
        call_gas_limit: int,
    ) -> int:
        """Run validation once with ``verification_gas_limit`` as the actual
        cap and return a limit validation is known to fit under.

        The in-contract estimate is a gasleft() measurement taken while
        validation runs under max_verification_gas, so it is only as good
        as the chain's gas accounting lets it be. On EIP-8037 chains
        (Glamsterdam, --eip8037) state-creation gas is
        refilled into the frame that undoes the creation, which makes any
        gasleft() difference spanning a create-then-reset undercount; the
        simulation contracts correct the EntryPoint deposit-slot case, but
        the same pattern inside the account's or paymaster's own frame is
        invisible to them. This pass tests the limit the way the
        callGasLimit search tests its guesses - as a limit - so whatever
        the measurement missed surfaces here instead of on-chain as
        AA23/AA21. Common case: one extra eth_call that passes. On a
        shortfall the limit is doubled until validation fits, then
        bisected back to within ~10%. Without the flag the estimate is
        returned untouched, with no extra call.
        """
        if not eip8037.enabled:
            return verification_gas_limit
        candidate = verification_gas_limit
        largest_failed = 0
        last_error: ValidationException | None = None
        for _ in range(self.VERIFICATION_GAS_MAX_DOUBLINGS + 1):
            error = await self._verification_gas_shortfall(
                user_operation, entrypoint, state_override_set_dict,
                candidate, call_gas_limit,
            )
            if error is None:
                break
            if candidate >= self.max_verification_gas:
                # the estimate passed under this very cap moments ago, so
                # this is state drift between the two calls, not a shortfall
                raise error
            largest_failed = candidate
            last_error = error
            candidate = min(candidate * 2, self.max_verification_gas)
        else:
            assert last_error is not None
            raise last_error

        if largest_failed == 0:
            return candidate

        low, high = largest_failed, candidate
        for _ in range(self.VERIFICATION_GAS_BISECTION_ROUNDS):
            if high - low <= high // 10:
                break
            mid = (low + high) // 2
            error = await self._verification_gas_shortfall(
                user_operation, entrypoint, state_override_set_dict,
                mid, call_gas_limit,
            )
            if error is None:
                high = mid
            else:
                low = mid
        logging.info(
            "verificationGasLimit estimate %s did not cover validation for "
            "sender %s on chain %s (%s); raised to %s",
            verification_gas_limit, user_operation.sender_address,
            self.chain_id, last_error.message, high,
        )
        return high

    async def _verification_gas_shortfall(
        self,
        user_operation: UserOperationType,
        entrypoint: str,
        state_override_set_dict: dict[str, Any],
        verification_gas_limit: int,
        call_gas_limit: int,
    ) -> ValidationException | None:
        """Validate under ``verification_gas_limit``; return the shortfall
        error if the limit was too small, None if validation fit."""
        user_operation.verification_gas_limit = verification_gas_limit
        user_operation.call_gas_limit = call_gas_limit
        try:
            # check-once at full call gas: only the validation phase is
            # under test, the callGasLimit estimate is not re-probed
            await self.simulate_handle_op_mod(
                user_operation,
                entrypoint,
                0,
                self.max_call_data_gas,
                False,
                True,
                state_override_set_dict,
            )
        except ValidationException as error:
            if any(
                code in error.message
                for code in self.VERIFICATION_GAS_SHORTFALL_CODES
            ):
                return error
            raise
        return None


@cache
def calculate_deposit_slot_index(address: str) -> str:
    # same deposit value slot for all entrypoints(for ep 0.6 this slot also has
    # the staked and stake values)
    return "0x" + keccak(
        encode(
            ["uint256", "uint256"],
            [int(address, 16), 0]  # slot = 0
        )
    ).hex()


def deep_union(dict1, dict2):
    dict1_copy = dict1.copy()
    for dict2_key, dict2_value in dict2.items():
        if (
            dict2_key in dict1_copy and
            isinstance(dict2_value, dict) and
            isinstance(dict1_copy[dict2_key], dict)
        ):
            dict1_copy[dict2_key] = deep_union(dict1_copy[dict2_key], dict2_value)
        else:
            dict1_copy[dict2_key] = dict2_value
    return dict1_copy
