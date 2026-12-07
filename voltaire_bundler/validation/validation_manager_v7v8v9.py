import os
import logging
from typing import Any
from eth_abi import decode, encode
from eth_utils import keccak
from eth_utils import ValidationError as EthUtilsValidationError
from eth_keys import KeyAPI
from eth_keys.exceptions import BadSignature
from rlp import encode as rlp_encode
import voltaire_bundler
from voltaire_bundler.bundle.exceptions import \
    OtherJsonRpcErrorCode, OtherJsonRpcErrorException, \
    ValidationException, ValidationExceptionCode
from voltaire_bundler.gas.eip7702_auth_gas import \
    AccountState, fetch_account_state
from voltaire_bundler.user_operation.user_operation_handler import decode_failed_op_event, decode_failed_op_with_revert_event
from voltaire_bundler.utils import latest_block_cache
from voltaire_bundler.user_operation.user_operation_v7v8v9 import UserOperationV7V8V9
from voltaire_bundler.user_operation.user_operation_handler_v7v8v9 import \
    UserOperationHandlerV7V8V9
from voltaire_bundler.utils.eth_client_utils import send_rpc_request_to_eth_client
from voltaire_bundler.user_operation.user_operation_v7v8v9 import \
        get_user_operation_hash
from voltaire_bundler.utils.load_bytecode import load_bytecode
from voltaire_bundler.user_operation.models import (
        AggregatorStakeInfo, FailedOp, FailedOpWithRevert, PaymasterValidationData,
        ReturnInfoV7, SenderValidationData, StakeInfo)
from voltaire_bundler.validation.tracer_manager import TracerManager
from .validation_manager import ValidationManager
from voltaire_bundler.custom_types import Address
from voltaire_bundler.gas import eip8037
from voltaire_bundler.utils.eip7702 import format_hex_array_for_rlp_encode


class ValidationManagerV7V8V9(ValidationManager):
    user_operation_handler: UserOperationHandlerV7V8V9

    def __init__(
        self,
        user_operation_handler: UserOperationHandlerV7V8V9,
        ethereum_node_urls: list[str],
        bundler_address: str,
        chain_id: int,
        is_unsafe: bool,
        is_legacy_mode: bool,
        enforce_gas_price_tolerance: int,
        enforce_pre_verification_gas_tolerance: int,
        ethereum_node_debug_trace_call_urls: list[str],
    ):
        self.user_operation_handler = user_operation_handler
        self.tracer_manager = TracerManager(ethereum_node_urls, bundler_address)
        self.ethereum_node_urls = ethereum_node_urls
        self.bundler_address = bundler_address
        self.chain_id = chain_id
        self.is_unsafe = is_unsafe
        self.is_legacy_mode = is_legacy_mode
        self.enforce_gas_price_tolerance = enforce_gas_price_tolerance
        self.enforce_pre_verification_gas_tolerance = enforce_pre_verification_gas_tolerance
        self.ethereum_node_debug_trace_call_urls = ethereum_node_debug_trace_call_urls

        package_directory = os.path.dirname(os.path.abspath(voltaire_bundler.__file__))
        bundler_collector_tracer_file = os.path.join(
            package_directory, "validation", "BundlerCollectorTracer.js"
        )
        with open(bundler_collector_tracer_file) as keyfile:
            self.bundler_collector_tracer = keyfile.read()

        self.entrypoint_code_override_v7 = load_bytecode(
            "EntryPointSimulationsV7.json")
        self.entrypoint_code_override_v7_arb = load_bytecode(
            "EntryPointSimulationsV7Arb.json")

        self.entrypoint_code_override_v8 = load_bytecode(
            "EntryPointSimulationsV8.json")
        self.entrypoint_code_override_v8_arb = load_bytecode(
            "EntryPointSimulationsV8Arb.json")
        
        self.entrypoint_code_override_v9 = load_bytecode(
            "EntryPointSimulationsV9.json")
        self.entrypoint_code_override_v9_arb = load_bytecode(
            "EntryPointSimulationsModV9Arb.json")

        # Populated at boot by ExecutionEndpoint.init_deployed_simulations
        # when the simulation contracts are pre-deployed on-chain.
        self.deployed_simulations_overrides: dict[str, str] = {}

    async def validate_user_operation(
        self,
        user_operation: UserOperationV7V8V9,
        entrypoint: str,
        block_number: str | None,
        min_block_number: str | None,
        min_stake: int,
        min_unstake_delay: int,
    ) -> tuple[
        StakeInfo,
        StakeInfo | None,
        StakeInfo | None,
        AggregatorStakeInfo | None,
        str,
        list[str] | None,
        dict[str, str | dict[str, str]] | None,
        bytes,
        str,
        str
    ]:
        debug_data: Any = None
        if self.is_unsafe:
            validation_result = await self.simulate_validation_without_tracing(
                user_operation, entrypoint, block_number, min_block_number
            )
        else:
            validation_result, debug_data = await self.simulate_validation_with_tracing(
                user_operation, entrypoint, block_number, min_block_number
            )
        (
            return_info,
            sender_stake_info,
            factory_stake_info,
            paymaster_stake_info,
            aggregator_stake_info,
            validated_at_block_number,
            validated_at_block_timestamp,
            validated_at_block_hash
        ) = ValidationManagerV7V8V9.decode_validation_result(validation_result)
        # Simulation just observed the chain head; share it with other
        # paths (eg the userop-logs fast path) to skip a redundant
        # eth_getBlockByNumber. Only publish when the simulation ran
        # against the live head — an explicit historical block_number
        # (eg the p2p re-verify path) would poison the cache with a
        # stale value.
        if block_number is None or block_number == "latest":
            latest_block_cache.publish(validated_at_block_number)
        ValidationManagerV7V8V9.verify_sig_and_timestamp(
            return_info.sender_validation_data.sig_failed,
            return_info.sender_validation_data.valid_until,
            return_info.sender_validation_data.valid_after,
            validated_at_block_timestamp,
            source="account",
        )
        ValidationManagerV7V8V9.verify_sig_and_timestamp(
            return_info.paymaster_validation_data.sig_failed,
            return_info.paymaster_validation_data.valid_until,
            return_info.paymaster_validation_data.valid_after,
            validated_at_block_timestamp,
            source="paymaster",
        )

        if (
            user_operation.eip7702_auth is not None and
            "address" in user_operation.eip7702_auth
        ):
            user_operation_hash = get_user_operation_hash(
                user_operation.to_list(),
                entrypoint,
                self.chain_id,
                user_operation.eip7702_auth["address"]
            )
        else:
            user_operation_hash = get_user_operation_hash(
                user_operation.to_list(), entrypoint, self.chain_id
            )

        if self.is_unsafe:
            addresses_called = None
            storage_map = None
        else:
            is_sender_staked = (
                sender_stake_info.stake >= min_stake and
                sender_stake_info.unstakeDelaySec >= min_unstake_delay
            )

            if user_operation.factory_address_lowercase is None:
                is_factory_staked = None
            elif user_operation.factory_address_lowercase == "0x7702000000000000000000000000000000000000":
                is_factory_staked = False
            else:
                is_factory_staked = (
                    factory_stake_info.stake >= min_stake and
                    factory_stake_info.unstakeDelaySec >= min_unstake_delay
                )
            if user_operation.paymaster_address_lowercase is None:
                is_paymaster_staked = None
            else:
                is_paymaster_staked = (
                    paymaster_stake_info.stake >= min_stake and
                    paymaster_stake_info.unstakeDelaySec >= min_unstake_delay
                )

            addresses_called, storage_map = await self.tracer_manager.validate_trace_results(
                user_operation,
                entrypoint,
                is_sender_staked,
                is_factory_staked,
                is_paymaster_staked,
                debug_data,
            )

        # preOpGas covers the account's and the paymaster's validation, and
        # each runs under its own limit, so the margin is taken against both.
        verification_cost = return_info.pre_op_gas - user_operation.pre_verification_gas
        verification_gas_limit = (
            user_operation.verification_gas_limit
            + (user_operation.paymaster_verification_gas_limit or 0)
        )
        extra_gas = verification_gas_limit - verification_cost

        if extra_gas < 2000:
            raise ValidationException(
                ValidationExceptionCode.SimulateValidation,
                f"verificationGas should have extra 2000 gas. has only {extra_gas}",
            )

        return (
            sender_stake_info,
            factory_stake_info,
            paymaster_stake_info,
            aggregator_stake_info,
            user_operation_hash,
            addresses_called,
            storage_map,
            return_info.paymaster_context,
            hex(validated_at_block_number),
            validated_at_block_hash
        )

    async def simulate_validation_without_tracing(
        self,
        user_operation: UserOperationV7V8V9,
        entrypoint: str,
        block_number: str | None,
        min_block_number: str | None = None,
        recursion_depth: int = 0
    ) -> str:
        recursion_depth = recursion_depth + 1
        if recursion_depth > 100:
            # this shouldn't happen
            logging.error(
                "simulate_validation_without_tracing recursion too deep."
            )
            raise ValidationException(
                ValidationExceptionCode.SimulateValidation,
                "",
            )

        call_data = ValidationManagerV7V8V9.encode_simulate_validation_calldata(
            user_operation, min_block_number)
        if entrypoint.lower() == "0x433709009b8330fda32311df1c2afa402ed8d009": # EP v0.09
            # arbitrum One or arbitrum sepolia
            if self.chain_id == 42161 or self.chain_id == 421614:
                entrypoint_code_override = self.entrypoint_code_override_v9_arb
            else:
                entrypoint_code_override = self.entrypoint_code_override_v9
        elif entrypoint.lower() == "0x4337084d9e255ff0702461cf8895ce9e3b5ff108": # EP v0.08
            # arbitrum One or arbitrum sepolia
            if self.chain_id == 42161 or self.chain_id == 421614:
                entrypoint_code_override = self.entrypoint_code_override_v8_arb
            else:
                entrypoint_code_override = self.entrypoint_code_override_v8
        else: # EP v0.07
            # arbitrum One or arbitrum sepolia
            if self.chain_id == 42161 or self.chain_id == 421614:
                entrypoint_code_override = self.entrypoint_code_override_v7_arb
            else:
                entrypoint_code_override = self.entrypoint_code_override_v7
        # If the simulation contract was found pre-deployed at boot, override
        # with a tiny delegatecall proxy pointing at it instead of shipping
        # the full ~40KB simulation bytecode on every eth_call. Delegatecall
        # keeps address(this)/storage = EntryPoint, so execution is identical.
        # Only the non-tracing path does this: an extra call frame would shift
        # the depths BundlerCollectorTracer relies on in the tracing path.
        entrypoint_code_override = self.deployed_simulations_overrides.get(
            entrypoint.lower(), entrypoint_code_override)
        state_overrides = {  # override the Entrypoint with EntryPointSimulations
            entrypoint: {"code": entrypoint_code_override},
            self.bundler_address: {
                # override the bundler address balance with a high value
                "balance": "0x314dc6448d9338c15b0a00000000",
            },
        }

        if user_operation.eip7702_auth is not None:
            new_code = await self.verify_authorization_and_get_code(
                user_operation
            )
            if new_code is not None:
                state_overrides[user_operation.sender_address] = {"code": new_code}

        params = [
            {
                "from": self.bundler_address,
                "to": entrypoint,
                "data": call_data,
            },
            block_number if block_number is not None else "latest",
            state_overrides
        ]
        if eip8037.enabled:
            # empty EIP-8037 state-gas reservoir, as in a real bundle
            params[0]["gas"] = eip8037.TX_GAS_LIMIT_CAP_HEX

        result: Any = await send_rpc_request_to_eth_client(
            self.ethereum_node_urls, "eth_call", params
        )
        if (
            "result" in result
        ):
            return result["result"][2:]
        elif ("error" in result and "message" in result["error"]):
            if (
                "current block number is not higher than minBlock" in
                result["error"]["message"]
            ):
                # reattempt to validate if current node is lagging
                # as we can't assume that the bundler is connected to the same
                # node during first and second validation
                logging.debug(
                    "reattempt to validate because of a lagging node."
                    f"current node latest block is less than: {min_block_number}."
                )
                return await self.simulate_validation_without_tracing(
                    user_operation,
                    entrypoint,
                    block_number,
                    min_block_number,
                    recursion_depth
                )
            if "data" in result["error"]:
                error_data = result["error"]["data"]
                selector = str(error_data[:10])
                error_params = error_data[10:]

                if selector == FailedOp.SELECTOR:
                    _, reason = decode_failed_op_event(error_params)
                    raise ValidationException(
                        ValidationExceptionCode.SimulateValidation,
                        "revert reason : " + reason,
                    )
                elif selector == FailedOpWithRevert.SELECTOR:
                    operation_index, reason, inner = decode_failed_op_with_revert_event(
                        error_params
                    )

                    raise ValidationException(
                        ValidationExceptionCode.SimulateValidation,
                        reason + str(
                            bytes([b for b in inner if b != 0]))
                    )

            raise ValidationException(
                ValidationExceptionCode.SimulateValidation,
                result["error"]["message"],
            )
        else:
            raise ValidationException(
                ValidationExceptionCode.SimulateValidation,
                "",
            )

    async def simulate_validation_with_tracing(
        self,
        user_operation: UserOperationV7V8V9,
        entrypoint: str,
        block_number: str | None,
        min_block_number: str | None = None,
        recursion_depth: int = 0
    ) -> tuple[str, str]:
        recursion_depth = recursion_depth + 1
        if recursion_depth > 100:
            # this shouldn't happen
            logging.error(
                "create_bundle_calldata_and_estimate_gas recursion too deep."
            )
            raise ValidationException(
                ValidationExceptionCode.SimulateValidation,
                "",
            )

        call_data = ValidationManagerV7V8V9.encode_simulate_validation_calldata(
            user_operation, min_block_number)
        if entrypoint.lower() == "0x433709009b8330fda32311df1c2afa402ed8d009": # EP v0.09
            # arbitrum One or arbitrum sepolia
            if self.chain_id == 42161 or self.chain_id == 421614:
                entrypoint_code_override = self.entrypoint_code_override_v9_arb
            else:
                entrypoint_code_override = self.entrypoint_code_override_v9
        elif entrypoint.lower() == "0x4337084d9e255ff0702461cf8895ce9e3b5ff108": # EP v0.08
            # arbitrum One or arbitrum sepolia
            if self.chain_id == 42161 or self.chain_id == 421614:
                entrypoint_code_override = self.entrypoint_code_override_v8_arb
            else:
                entrypoint_code_override = self.entrypoint_code_override_v8
        else: # EP v0.07
            # arbitrum One or arbitrum sepolia
            if self.chain_id == 42161 or self.chain_id == 421614:
                entrypoint_code_override = self.entrypoint_code_override_v7_arb
            else:
                entrypoint_code_override = self.entrypoint_code_override_v7
        state_overrides = {  # override the Entrypoint with EntryPointSimulations
            entrypoint: {"code": entrypoint_code_override},
            self.bundler_address: {
                # override the bundler address balance with a high value
                "balance": "0x314dc6448d9338c15b0a00000000",
            },
        }

        if user_operation.eip7702_auth is not None:
            new_code = await self.verify_authorization_and_get_code(
                user_operation
            )
            if new_code is not None:
                state_overrides[user_operation.sender_address] = {"code": new_code}
        params = [
            {
                "from": self.bundler_address,
                "to": entrypoint,
                "data": call_data,
            },
            block_number if block_number is not None else "latest",
            {
                "tracer": self.bundler_collector_tracer,
                "stateOverrides": state_overrides
            }
        ]
        if eip8037.enabled:
            # empty EIP-8037 state-gas reservoir, as in a real bundle
            params[0]["gas"] = eip8037.TX_GAS_LIMIT_CAP_HEX
        res: Any = await send_rpc_request_to_eth_client(
            self.ethereum_node_debug_trace_call_urls, "debug_traceCall", params
        )
        if "result" in res:
            debug_data = res["result"]
            selector = debug_data["calls"][-1]["data"][:10]
            remaining_result = debug_data["calls"][-1]["data"][10:]
            if selector == FailedOp.SELECTOR:
                _, reason = decode_failed_op_event(remaining_result)
                raise ValidationException(
                    ValidationExceptionCode.SimulateValidation,
                    "revert reason : " + reason,
                )
            elif selector == FailedOpWithRevert.SELECTOR:
                operation_index, reason, inner = decode_failed_op_with_revert_event(
                    remaining_result
                )

                raise ValidationException(
                    ValidationExceptionCode.SimulateValidation,
                    reason + str(
                        bytes([b for b in inner if b != 0]))
                )
            elif selector == "0x08c379a0":  # Error(string)
                reason = decode(
                    ["string"], bytes.fromhex(remaining_result)
                )  # decode revert message
                if (
                    "current block number is not higher than minBlock" in
                    reason
                ):
                    # reattempt to validate if current node is lagging
                    # as we can't assume that the bundler is connected to the same
                    # node during first and second validation
                    logging.debug(
                        "reattempt to validate because of a lagging node."
                        f"current node latest block is less than: {min_block_number}."
                    )
                    return await self.simulate_validation_with_tracing(
                        user_operation,
                        entrypoint,
                        block_number,
                        min_block_number,
                        recursion_depth
                    )

                raise ValidationException(
                    ValidationExceptionCode.SimulateValidation,
                    reason[0],
                )

            validation_result = debug_data["calls"][-1]["data"][2:]
            return validation_result, debug_data

        elif "error" in res and "message" in res["error"]:
            raise ValidationException(
                ValidationExceptionCode.SimulateValidation,
                res["error"]["message"]
            )
        else:
            raise ValidationException(
                ValidationExceptionCode.SimulateValidation,
                "Invalid Validation result from debug_traceCall",
            )

    async def verify_authorization_and_get_code(
        self,
        user_operation: UserOperationV7V8V9,
    ) -> str | None:
        """Check the operation's EIP-7702 tuple and return the delegation
        code to override the sender with for simulation, or None when the
        tuple is a no-op (already delegated to that address, or stale
        nonce). The sender's state is taken from the operation when the
        preVerificationGas check of the same submit already read it, and
        consumed, so a re-validation at bundle time reads fresh state."""
        assert user_operation.eip7702_auth is not None
        state = user_operation.eip7702_account_state
        user_operation.eip7702_account_state = None
        if state is None:
            try:
                state = await fetch_account_state(
                    self.ethereum_node_urls, user_operation.sender_address
                )
            except Exception as exc:
                raise OtherJsonRpcErrorException(
                    OtherJsonRpcErrorCode.InternalError,
                    "could not read the sender's state to check its "
                    f"eip7702Auth: {exc!r}",
                )
        return check_authorization_and_get_code(
            user_operation.sender_address, user_operation.eip7702_auth,
            state, self.chain_id,
        )

    @staticmethod
    def decode_validation_result(
        solidity_error_params: str,
    ) -> tuple[ReturnInfoV7, StakeInfo, StakeInfo,
               StakeInfo, AggregatorStakeInfo, int, int, str]:
        VALIDATION_RESULT_ABI = [
            "((uint256,uint256,uint256,uint256,bytes),(uint256,uint256),(uint256,uint256),(uint256,uint256),(address,(uint256,uint256)))",
            "uint256", "uint256", "bytes32"
        ]
        try:
            decode_result = decode(
                    VALIDATION_RESULT_ABI, bytes.fromhex(solidity_error_params)
            )
            validation_result_decoded = decode_result[0]
            validated_at_block_number = decode_result[1]
            validated_at_block_timestamp = decode_result[2]
            validated_at_block_hash = decode_result[3]
        except Exception:
            raise ValidationException(
                ValidationExceptionCode.SimulateValidation,
                str(bytes.fromhex(solidity_error_params)),
            )

        return_info_arr = validation_result_decoded[0]

        sender_validation_data_bytes = encode(["uint256"], [return_info_arr[2]])
        sender_validation_data_int = int(sender_validation_data_bytes.hex() ,16)
        if sender_validation_data_int > 1:
            sig_failed_or_aggregator = sender_validation_data_bytes[12:].hex()
            if int(sig_failed_or_aggregator, 16) > 1:
                sender_sig_failed = None
                aggregator = '0x' + sig_failed_or_aggregator
            else:
                sender_sig_failed = (int(sig_failed_or_aggregator, 16) == 1)
                aggregator = None
            sender_valid_until_int = int(sender_validation_data_bytes[6:12].hex(), 16)
            if sender_valid_until_int == 0:
                sender_valid_until = 18446744073709551615  # type(uint64).max
            else:
                sender_valid_until = sender_valid_until_int
            sender_valid_after = int(sender_validation_data_bytes[:6].hex() ,16)
        else:
            # the most likely validation_data_int is either 0 or 1
            # this is why a separate branch is created
            sender_sig_failed = (sender_validation_data_int == 1)
            aggregator = None
            sender_valid_until = 18446744073709551615  # type(uint64).max
            sender_valid_after = 0
        sender_validation_data = SenderValidationData(
            sig_failed=sender_sig_failed,
            aggregator=aggregator,
            valid_until=sender_valid_until,
            valid_after=sender_valid_after
        )

        paymaster_validation_data_bytes = encode(["uint256"], [return_info_arr[3]])
        paymaster_validation_data_int = int(paymaster_validation_data_bytes.hex() ,16)
        if paymaster_validation_data_int > 1:
            paymaster_sig_failed = (
                int(paymaster_validation_data_bytes[12:].hex(), 16) == 1
            )
            paymaster_valid_until_int = int(paymaster_validation_data_bytes[6:12].hex(), 16)
            if paymaster_valid_until_int == 0:
                paymaster_valid_until = 18446744073709551615  # type(uint64).max
            else:
                paymaster_valid_until = paymaster_valid_until_int
            paymaster_valid_after = int(paymaster_validation_data_bytes[:6].hex() ,16)
        else:
            # the most likely validation_data_int is either 0 or 1
            # this is why a separate branch is created
            paymaster_sig_failed = (paymaster_validation_data_int == 1)
            paymaster_valid_until = 18446744073709551615  # type(uint64).max
            paymaster_valid_after = 0

        paymaster_validation_data = PaymasterValidationData(
            sig_failed=paymaster_sig_failed,
            valid_until=paymaster_valid_until,
            valid_after=paymaster_valid_after
        )

        return_info = ReturnInfoV7(
            pre_op_gas=return_info_arr[0],
            prefund=return_info_arr[1],
            sender_validation_data=sender_validation_data,
            paymaster_validation_data=paymaster_validation_data,
            paymaster_context=return_info_arr[4],
        )
        sender_info_arr = validation_result_decoded[1]
        sender_info = StakeInfo(
            stake=sender_info_arr[0], unstakeDelaySec=sender_info_arr[1]
        )

        factory_info_arr = validation_result_decoded[2]
        factory_info = StakeInfo(
            stake=factory_info_arr[0], unstakeDelaySec=factory_info_arr[1]
        )

        paymaster_info_arr = validation_result_decoded[3]
        paymaster_info = StakeInfo(
            stake=paymaster_info_arr[0], unstakeDelaySec=paymaster_info_arr[1]
        )

        aggregator_staked_arr = validation_result_decoded[4]
        aggregator_staked_info = AggregatorStakeInfo(
            aggregator=aggregator_staked_arr[0],
            stake_info=StakeInfo(
                aggregator_staked_arr[1][0], aggregator_staked_arr[1][1]
            )
        )

        return (
            return_info,
            sender_info,
            factory_info,
            paymaster_info,
            aggregator_staked_info,
            validated_at_block_number,
            validated_at_block_timestamp,
            validated_at_block_hash
        )

    @staticmethod
    def encode_simulate_validation_calldata(
        user_operation: UserOperationV7V8V9, min_block_number: str | None = None
    ) -> str:
        # simulateValidation(entrypoint solidity function) will always revert
        function_selector = "0x6ffd58b7"
        params = encode(
            [
                "(address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes)",
                "uint256"
            ],
            [
                user_operation.to_list(),
                int(min_block_number, 16) if min_block_number is not None else 0
            ]
        )
        return function_selector + params.hex()


def check_authorization_and_get_code(
    sender_address: Address,
    authorization: dict[str, str],
    state: AccountState,
    bundler_chain_id: int,
) -> str | None:
    """Pure part of the EIP-7702 tuple check: chain id, signature recovers
    to the sender, then the delegation code to simulate with, or None
    when the tuple would be skipped on chain (already delegated to that
    address, or the nonce does not match the authority's)."""
    chain_id = int(authorization["chainId"], 16)
    if chain_id != bundler_chain_id and chain_id != 0:
        raise ValidationException(
            ValidationExceptionCode.InvalidFields,
            "Invalid eip7702Auth chainId.",
        )

    auth_hash = keccak(
        bytes.fromhex(
            "05" +  # magic value
            rlp_encode(
                format_hex_array_for_rlp_encode(
                    [
                        authorization["chainId"],
                        authorization["address"],
                        authorization["nonce"],
                    ]
                )
            ).hex()
        )
    )
    try:
        y_parity = authorization["yParity"]
        r = authorization["r"]
        s = authorization["s"]
        signature = KeyAPI.Signature(
            vrs=(
                int(y_parity, 16),
                int(r, 16),
                int(s, 16)
            )
        )
        auth_signer_address = signature.recover_public_key_from_msg_hash(
            auth_hash
        ).to_address()
    except (EthUtilsValidationError, BadSignature) as excp:
        logging.error(
            f"Failed to recover authorization for address: {authorization["address"]}."
            f"error:{str(excp)}"
        )
        raise ValidationException(
            ValidationExceptionCode.InvalidFields,
            f"Failed to recover authorization for address: {authorization["address"]}."
        )
    if sender_address.lower() != auth_signer_address.lower():
        raise ValidationException(
            ValidationExceptionCode.InvalidFields,
            f"Userop sender: {sender_address} is not equal to auth signer "
            f"recovered address {auth_signer_address}"
        )

    new_code = "0xef0100" + authorization["address"][2:]
    new_code_hash = "0x" + keccak(hexstr=new_code).hex()
    if (
            state.code_hash.lower() == new_code_hash or
            int(authorization["nonce"], 16) != state.nonce
    ):
        return None
    return new_code
