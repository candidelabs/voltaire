import asyncio
import logging
import time
import traceback
import math
from typing import Any, Optional

from voltaire_bundler.bundle.exceptions import \
    ExecutionException, OtherJsonRpcErrorCode, OtherJsonRpcErrorException, \
    UserOpFoundException, UserOpReceiptFoundException, ValidationException, ValidationExceptionCode
from voltaire_bundler.cli_manager import ConditionalRpc
from voltaire_bundler.event_bus_manager.endpoint import Endpoint
from voltaire_bundler.custom_types import Address
from voltaire_bundler.user_operation.user_operation_handler import \
        get_deposit_info
from voltaire_bundler.user_operation.user_operation_v6 import \
        UserOperationV6
from voltaire_bundler.user_operation.user_operation_v7v8v9 import \
        UserOperationV7V8V9
from voltaire_bundler.user_operation.user_operation import \
        is_user_operation_hash, verify_and_get_address, verify_and_get_uint
from voltaire_bundler.user_operation.user_operation_handler_v6 import \
    UserOperationHandlerV6
from voltaire_bundler.user_operation.user_operation_handler_v7v8v9 import \
    UserOperationHandlerV7V8V9
from voltaire_bundler.user_operation.user_operation_handler import \
    fell_user_operation_optional_parameters_for_estimateUserOperationGas
from voltaire_bundler.gas import eip8037
from voltaire_bundler.gas.eip7702_auth_gas import Eip7702AuthGas
from voltaire_bundler.gas.gas_price_cache import \
    GasPriceCache, GasPriceUnavailableError
from voltaire_bundler.utils.cache import PersistentFIFOCache
from voltaire_bundler.utils.deployed_simulations import check_deployed_simulations
from voltaire_bundler.utils.eth_client_utils import send_rpc_request_to_eth_client

from .bundle.bundle_manager import BundlerManager
from .mempool.mempool_manager_v6 import LocalMempoolManagerV6
from .mempool.mempool_manager_v7 import LocalMempoolManagerV7
from .mempool.mempool_manager_v8 import LocalMempoolManagerV8
from .mempool.mempool_manager_v9 import LocalMempoolManagerV9
from .mempool.reputation_manager import ReputationManager

user_operation_by_hash_cache: dict[str, dict] = {}
user_operation_receipt_cache: dict[str, dict] = {}

# Composite-key cache: "{entrypoint_lowercase}:{userOpHash}" -> validated_at_block_hex.
# Flattening the previous per-entrypoint nested dict keeps the cache interface
# uniform across all four caches; the on-disk tier stores one row per entry
# with the composite primary key.
user_operation_seen_cache = PersistentFIFOCache(name="user_operation_seen")

_SEEN_CACHE_ENTRYPOINTS = (
    LocalMempoolManagerV6.entrypoint_lowercase,
    LocalMempoolManagerV7.entrypoint_lowercase,
    LocalMempoolManagerV8.entrypoint_lowercase,
    LocalMempoolManagerV9.entrypoint_lowercase,
)


async def search_user_operation_seen_cache(
    user_operation_hash: str,
) -> tuple[str, str] | None:
    """Return ``(validated_at_block_hex, entrypoint_lowercase)`` if the hash
    has been seen, else ``None``. One bulk cache lookup covers all four
    entrypoint versions; hits are resolved in entrypoint priority order."""
    keys = [
        f"{ep}:{user_operation_hash}" for ep in _SEEN_CACHE_ENTRYPOINTS
    ]
    found = await user_operation_seen_cache.get_many(keys)
    # Re-walk in entrypoint priority order so we return the same answer as
    # the previous one-at-a-time loop if a hash somehow lives under more
    # than one entrypoint key.
    for entrypoint_lowercase in _SEEN_CACHE_ENTRYPOINTS:
        key = f"{entrypoint_lowercase}:{user_operation_hash}"
        if key in found:
            return found[key], entrypoint_lowercase
    return None


class ExecutionEndpoint(Endpoint):
    ethereum_node_urls: list[str]
    bundle_manager: BundlerManager
    user_operation_handler_v6: Optional[UserOperationHandlerV6]
    user_operation_handler_v7v8v9: UserOperationHandlerV7V8V9
    reputation_manager: ReputationManager
    chain_id: int
    local_mempool_manager_v6: Optional[LocalMempoolManagerV6]
    local_mempool_manager_v7: LocalMempoolManagerV7
    local_mempool_manager_v8: LocalMempoolManagerV8
    local_mempool_manager_v9: LocalMempoolManagerV9
    is_eip7702: bool

    def __init__(
        self,
        ethereum_node_urls: list[str],
        bundle_node_urls: list[str],
        bundler_secrets_per_ep: dict[str, tuple[Address, str]],
        chain_id: int,
        is_unsafe: bool,
        is_debug: bool,
        is_legacy_mode: bool,
        conditional_rpc: ConditionalRpc | None,
        flashbots_protect_node_urls: list[str] | None,
        bundle_interval: float,
        max_fee_per_gas_percentage_multiplier: int,
        max_priority_fee_per_gas_percentage_multiplier: int,
        enforce_gas_price_tolerance: int,
        enforce_pre_verification_gas_tolerance: int,
        ethereum_node_debug_trace_call_urls: list[str],
        ethereum_node_eth_get_logs_urls: list[str],
        max_verification_gas: int,
        max_call_data_gas: int,
        disable_v6: bool,
        logs_incremental_range: int,
        logs_number_of_ranges: int,
        reputation_whitelist: list[str],
        reputation_blacklist: list[str],
        is_eip7702: bool,
        min_stake: int,
        min_unstake_delay: int,
        bundle_gas_estimation_multiplier: float,
        enable_banning: bool,
        logs_fallback_recent_window: int,
        gas_price_cache: GasPriceCache,
        eip7702_auth_gas: Eip7702AuthGas | None = None,
        bundle_tip_cap_multiplier: int = 5,
    ):
        super().__init__("bundler_endpoint")
        self.ethereum_node_urls = ethereum_node_urls
        self.chain_id = chain_id

        bundler_address_v6, _ = bundler_secrets_per_ep["v6"]
        bundler_address_v7, _ = bundler_secrets_per_ep["v7"]
        bundler_address_v8, _ = bundler_secrets_per_ep["v8"]
        bundler_address_v9, _ = bundler_secrets_per_ep["v9"]

        # The shared v7/v8/v9 user-operation handler only uses ``bundler_address``
        # as the ``from`` for simulation eth_calls — the balance is state-
        # overridden to a sentinel value, so any of the three EOAs works.
        # Pass the v7 address to keep behavior deterministic.
        self.user_operation_handler_v7v8v9 = UserOperationHandlerV7V8V9(
            chain_id,
            ethereum_node_urls,
            bundler_address_v7,
            is_legacy_mode,
            ethereum_node_eth_get_logs_urls,
            max_verification_gas,
            max_call_data_gas,
            logs_incremental_range,
            logs_number_of_ranges,
            logs_fallback_recent_window,
            gas_price_cache,
            eip7702_auth_gas=eip7702_auth_gas,
        )

        self.local_mempool_manager_v9 = LocalMempoolManagerV9(
            self.user_operation_handler_v7v8v9,
            ethereum_node_urls,
            bundler_address_v9,
            chain_id,
            is_unsafe,
            enforce_gas_price_tolerance,
            enforce_pre_verification_gas_tolerance,
            is_legacy_mode,
            ethereum_node_debug_trace_call_urls,
            reputation_whitelist,
            reputation_blacklist,
            min_stake,
            min_unstake_delay,
            enable_banning,
        )

        self.local_mempool_manager_v8 = LocalMempoolManagerV8(
            self.user_operation_handler_v7v8v9,
            ethereum_node_urls,
            bundler_address_v8,
            chain_id,
            is_unsafe,
            enforce_gas_price_tolerance,
            enforce_pre_verification_gas_tolerance,
            is_legacy_mode,
            ethereum_node_debug_trace_call_urls,
            reputation_whitelist,
            reputation_blacklist,
            min_stake,
            min_unstake_delay,
            enable_banning,
        )

        self.local_mempool_manager_v7 = LocalMempoolManagerV7(
            self.user_operation_handler_v7v8v9,
            ethereum_node_urls,
            bundler_address_v7,
            chain_id,
            is_unsafe,
            enforce_gas_price_tolerance,
            enforce_pre_verification_gas_tolerance,
            is_legacy_mode,
            ethereum_node_debug_trace_call_urls,
            reputation_whitelist,
            reputation_blacklist,
            min_stake,
            min_unstake_delay,
            enable_banning,
        )

        if disable_v6:
            self.user_operation_handler_v6 = None
            self.local_mempool_manager_v6 = None
        else:
            self.user_operation_handler_v6 = UserOperationHandlerV6(
                chain_id,
                ethereum_node_urls,
                bundler_address_v6,
                is_legacy_mode,
                ethereum_node_eth_get_logs_urls,
                max_verification_gas,
                max_call_data_gas,
                logs_incremental_range,
                logs_number_of_ranges,
                logs_fallback_recent_window,
                gas_price_cache,
            )

            self.local_mempool_manager_v6 = LocalMempoolManagerV6(
                self.user_operation_handler_v6,
                ethereum_node_urls,
                bundler_address_v6,
                chain_id,
                is_unsafe,
                enforce_gas_price_tolerance,
                enforce_pre_verification_gas_tolerance,
                is_legacy_mode,
                ethereum_node_debug_trace_call_urls,
                reputation_whitelist,
                reputation_blacklist,
                min_stake,
                min_unstake_delay,
                enable_banning,
            )

        self.bundle_manager = BundlerManager(
            self.local_mempool_manager_v6,
            self.local_mempool_manager_v7,
            self.local_mempool_manager_v8,
            self.local_mempool_manager_v9,
            ethereum_node_urls,
            ethereum_node_eth_get_logs_urls,
            bundle_node_urls,
            bundler_secrets_per_ep,
            chain_id,
            is_legacy_mode,
            conditional_rpc,
            flashbots_protect_node_urls,
            max_fee_per_gas_percentage_multiplier,
            max_priority_fee_per_gas_percentage_multiplier,
            bundle_gas_estimation_multiplier,
            gas_price_cache,
            bundle_tip_cap_multiplier=bundle_tip_cap_multiplier,
        )
        self.disable_v6 = disable_v6
        self.is_eip7702 = is_eip7702

        asyncio.ensure_future(self.execute_cron_job(is_debug, bundle_interval))

    async def execute_cron_job(self, is_debug: bool, bundle_interval: float) -> None:
        if not is_debug:
            while True:
                # Sleep the REMAINDER of the interval, not the full interval,
                # so each cycle is `bundle_interval` end-to-end rather than
                # `bundle_duration + bundle_interval`. Without this, a tick
                # whose work exceeds bundle_interval drags every subsequent
                # tick later — and the monitor re-add loop downstream gets
                # progressively more userops past the 5s staleness threshold,
                # compounding the slip.
                t0 = time.monotonic()
                try:
                    await self.bundle_manager.send_next_bundle()
                except (ValidationException, ExecutionException) as excp:
                    logging.exception(excp.message)
                except Exception:
                    # Deliberately catch Exception, not bare `except`, so
                    # asyncio.CancelledError propagates and shutdown works.
                    logging.error(traceback.format_exc())

                elapsed = time.monotonic() - t0
                await asyncio.sleep(max(0.0, bundle_interval - elapsed))

    async def init_deployed_simulations(self) -> None:
        """Check at boot if the simulation contracts are pre-deployed at
        their canonical deterministic addresses (logging the result per
        contract) and, if so, have the validation managers use a tiny
        delegatecall-proxy code override pointing at the deployed contract
        instead of the full ~40KB simulation bytecode on every eth_call."""
        deployed_overrides = await check_deployed_simulations(
            self.ethereum_node_urls, self.chain_id, self.disable_v6
        )
        if not deployed_overrides:
            return
        validation_managers = [
            self.local_mempool_manager_v9.validation_manager,
            self.local_mempool_manager_v8.validation_manager,
            self.local_mempool_manager_v7.validation_manager,
        ]
        if self.local_mempool_manager_v6 is not None:
            validation_managers.append(
                self.local_mempool_manager_v6.validation_manager)
        for validation_manager in validation_managers:
            validation_manager.deployed_simulations_overrides.update(
                deployed_overrides)

    async def start_execution_endpoint(self) -> None:
        await self.init_deployed_simulations()
        self.add_events_and_response_functions_by_prefix(
            prefix="_event_", decorator_func=exception_handler_decorator
        )
        async with asyncio.TaskGroup() as task_group:
            task_group.create_task(self.start_server("bundler_endpoint.ipc"))

    async def _event_rpc_chainId(self, req_arguments: list) -> str:
        return hex(self.chain_id)

    async def _event_rpc_supportedEntryPoints(self, _) -> list:
        entrypoints = [
            self.local_mempool_manager_v9.entrypoint,
            self.local_mempool_manager_v8.entrypoint,
            self.local_mempool_manager_v7.entrypoint,
        ]
        if self.local_mempool_manager_v6 is not None:
            entrypoints.append(self.local_mempool_manager_v6.entrypoint)
        return entrypoints

    async def _event_rpc_estimateUserOperationGas(
            self, req_arguments: list) -> dict[str, str]:
        useroperation_arg = req_arguments[0]
        state_override_set_dict: dict[str, Any] = {}
        if req_arguments[2] is not None:
            state_override_set_dict: dict[str, Any] = req_arguments[2]
            if not isinstance(state_override_set_dict, dict):
                raise ValidationException(
                    ValidationExceptionCode.InvalidFields,
                    "Invalid state override set",
                )

        input_entrypoint: Address = req_arguments[1]
        if isinstance(input_entrypoint, str):
            input_entrypoint = Address(input_entrypoint.lower())
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Invalid entrypoint",
            )

        if (
            "eip7702Auth" in useroperation_arg and
            useroperation_arg["eip7702Auth"] is not None
        ):
            if (
                not self.is_eip7702 or
                (
                    input_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase
                )
            ):
                raise ValidationException(
                    ValidationExceptionCode.InvalidFields,
                    "EIP-7702 tuples are not supported",
                )

            auth_chain_id = verify_and_get_uint(
                "eip7702Auth.chainId",
                useroperation_arg["eip7702Auth"]["chainId"]
            )
            if auth_chain_id != 0 and auth_chain_id != self.chain_id:
                raise ValidationException(
                    ValidationExceptionCode.InvalidFields,
                    "Invalid EIP-7702 tuple chainId.",
                )

            _ = verify_and_get_address(
                    "eip7702Auth.address",
                    useroperation_arg["eip7702Auth"]["address"]
            )

        if (
            input_entrypoint == LocalMempoolManagerV7.entrypoint_lowercase or
            input_entrypoint == LocalMempoolManagerV8.entrypoint_lowercase or
            input_entrypoint == LocalMempoolManagerV9.entrypoint_lowercase
        ):
            if input_entrypoint == LocalMempoolManagerV9.entrypoint_lowercase:
                entrypoint = LocalMempoolManagerV9.entrypoint
            elif input_entrypoint == LocalMempoolManagerV8.entrypoint_lowercase:
                entrypoint = LocalMempoolManagerV8.entrypoint
            else:
                entrypoint = LocalMempoolManagerV7.entrypoint
            user_operation_with_optional_params = (
                fell_user_operation_optional_parameters_for_estimateUserOperationGas(
                    useroperation_arg))
            user_operation = UserOperationV7V8V9(
                user_operation_with_optional_params)
            gas_manager = self.user_operation_handler_v7v8v9.gas_manager
            (
                call_gas_limit_hex,
                preverification_gas_hex,
                verification_gas_hex,
            ) = await gas_manager.estimate_user_operation_gas(
                user_operation,
                entrypoint,
                state_override_set_dict,
            )
            estimated_gas_json = {
                "callGasLimit": call_gas_limit_hex,
                "preVerificationGas": preverification_gas_hex,
                "verificationGasLimit": verification_gas_hex,
            }
        elif (input_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase and
              self.user_operation_handler_v6 is not None):
            entrypoint = LocalMempoolManagerV6.entrypoint
            user_operation_with_optional_params = (
                fell_user_operation_optional_parameters_for_estimateUserOperationGas(
                    useroperation_arg)
            )
            user_operation = UserOperationV6(
                user_operation_with_optional_params)
            gas_manager = self.user_operation_handler_v6.gas_manager
            (
                call_gas_limit_hex,
                preverification_gas_hex,
                verification_gas_hex,
            ) = await gas_manager.estimate_user_operation_gas(
                user_operation,
                entrypoint,
                state_override_set_dict,
            )
            estimated_gas_json = {
                "callGasLimit": call_gas_limit_hex,
                "preVerificationGas": preverification_gas_hex,
                "verificationGasLimit": verification_gas_hex,
            }
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Unsupported entrypoint",
            )

        if eip8037.enabled:
            # quote only what can be bundled: fill in the estimate and check
            # the operation fits a bundle within the transaction gas cap
            user_operation.call_gas_limit = int(call_gas_limit_hex, 16)
            user_operation.pre_verification_gas = int(preverification_gas_hex, 16)
            user_operation.verification_gas_limit = int(verification_gas_hex, 16)
            eip8037.check_operation_fits(
                user_operation,
                await gas_manager.bundle_gas_for_pre_verification_gas(
                    user_operation, entrypoint
                ),
            )

        return estimated_gas_json

    async def _event_rpc_sendUserOperation(self, req_arguments: list) -> str:
        useroperation_arg = req_arguments[0]
        input_entrypoint: Address = req_arguments[1]
        if isinstance(input_entrypoint, str):
            input_entrypoint = Address(input_entrypoint.lower())
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Invalid entrypoint",
            )
        if (
            "eip7702Auth" in useroperation_arg and
            useroperation_arg["eip7702Auth"] is not None and
            (
                not self.is_eip7702 or
                input_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase
            )
        ):
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "EIP-7702 tuples are not supported",
            )
        if input_entrypoint == LocalMempoolManagerV9.entrypoint_lowercase:
            user_operation = UserOperationV7V8V9(useroperation_arg)
            local_mempool = self.local_mempool_manager_v9
        elif input_entrypoint == LocalMempoolManagerV8.entrypoint_lowercase:
            user_operation = UserOperationV7V8V9(useroperation_arg)
            local_mempool = self.local_mempool_manager_v8
        elif input_entrypoint == LocalMempoolManagerV7.entrypoint_lowercase:
            user_operation = UserOperationV7V8V9(useroperation_arg)
            local_mempool = self.local_mempool_manager_v7
        elif (input_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase and
                self.local_mempool_manager_v6 is not None):
            user_operation = UserOperationV6(useroperation_arg)
            local_mempool = self.local_mempool_manager_v6
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Unsupported entrypoint",
            )

        if self.chain_id in (5031, 50312):  # Somnia
            MAX_GAS_PER_USER_OPERATION = 50_000_000
        else:
            MAX_GAS_PER_USER_OPERATION = 15_000_000
        max_gas = user_operation.get_max_gas_without_pre_verification_gas()
        if max_gas > MAX_GAS_PER_USER_OPERATION:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                f"UserOperation max gas {max_gas} "
                f"is larger than {MAX_GAS_PER_USER_OPERATION}",
            )
        if eip8037.enabled:
            # what the bundle transaction carries of preVerificationGas,
            # not the L1 data fee of an OP-stack chain
            eip8037.check_operation_fits(
                user_operation,
                await local_mempool.user_operation_handler.gas_manager
                .bundle_gas_for_pre_verification_gas(
                    user_operation, local_mempool.entrypoint
                ),
            )

        user_operation_hash = await local_mempool.add_user_operation(
            user_operation
        )
        if user_operation.validated_at_block_hex is not None:
            user_operation_seen_cache.set(
                f"{input_entrypoint}:{user_operation_hash}",
                user_operation.validated_at_block_hex,
            )

        return user_operation_hash

    async def _event_rpc_getUserOperationByHash(
            self, req_arguments: list) -> dict | None:
        global user_operation_by_hash_cache
        user_operation_hash = req_arguments[0]
        if not is_user_operation_hash(user_operation_hash):
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Missing/invalid userOpHash",
            )
        if user_operation_hash in user_operation_by_hash_cache:
            return user_operation_by_hash_cache[user_operation_hash]

        search_result = await search_user_operation_seen_cache(user_operation_hash)
        if search_result is not None:
            cached_block_hex, cached_entrypoint = search_result
        else:
            cached_block_hex, cached_entrypoint = None, None

        # The seen-cache survives restarts, so a hit can point at v0.6
        # even when this process started with --disable_v6. Drop the hint
        # in that case so we still fan out to the enabled handlers instead
        # of building an empty task set (which would crash asyncio.wait).
        if (
            cached_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase
            and self.user_operation_handler_v6 is None
        ):
            cached_entrypoint = None

        user_operation_by_hash_json_ops = []
        if (
            self.local_mempool_manager_v6 is not None and
            self.user_operation_handler_v6 is not None and
            (cached_entrypoint is None or cached_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase)
        ):
            user_operation_by_hash_json_ops.append(
                asyncio.create_task(
                    self.user_operation_handler_v6.get_user_operation_by_hash_rpc(
                        user_operation_hash,
                        LocalMempoolManagerV6.entrypoint,
                        self.local_mempool_manager_v6.senders_to_senders_mempools.values(),
                        cached_block_hex,
                    )
                )
            )
        if cached_entrypoint is None or cached_entrypoint == LocalMempoolManagerV9.entrypoint_lowercase:
            user_operation_by_hash_json_ops.append(
                asyncio.create_task(
                    self.user_operation_handler_v7v8v9.get_user_operation_by_hash_rpc(
                        user_operation_hash,
                        LocalMempoolManagerV9.entrypoint,
                        self.local_mempool_manager_v9.senders_to_senders_mempools.values(),
                        cached_block_hex,
                    )
                )
            )

        if cached_entrypoint is None or cached_entrypoint == LocalMempoolManagerV8.entrypoint_lowercase:
            user_operation_by_hash_json_ops.append(
                asyncio.create_task(
                    self.user_operation_handler_v7v8v9.get_user_operation_by_hash_rpc(
                        user_operation_hash,
                        LocalMempoolManagerV8.entrypoint,
                        self.local_mempool_manager_v8.senders_to_senders_mempools.values(),
                        cached_block_hex,
                    )
                )
            )

        if cached_entrypoint is None or cached_entrypoint == LocalMempoolManagerV7.entrypoint_lowercase:
            user_operation_by_hash_json_ops.append(
                asyncio.create_task(
                    self.user_operation_handler_v7v8v9.get_user_operation_by_hash_rpc(
                        user_operation_hash,
                        LocalMempoolManagerV7.entrypoint,
                        self.local_mempool_manager_v7.senders_to_senders_mempools.values(),
                        cached_block_hex,
                    )
                )
            )
        done, _ = await asyncio.wait(
            user_operation_by_hash_json_ops,
            return_when=asyncio.FIRST_EXCEPTION
        )

        for res in done:
            excep = res.exception()
            # UserOpFoundException raised means a successful result was returned
            if isinstance(excep, UserOpFoundException):
                # clear cache if bigger than 10_000
                if len(user_operation_by_hash_cache) > 10_000:
                    user_operation_by_hash_cache = {}
                if excep.user_op_by_hash_result["blockNumber"] is not None:
                    user_operation_by_hash_cache[
                        user_operation_hash] = excep.user_op_by_hash_result

                # there can only be one successful result, so return the first result
                return excep.user_op_by_hash_result
            elif excep is not None:
                # reraise the exception if it is not UserOpFoundException
                raise excep

        # if not found, check monitoring system
        # for the period between a user op leaves the local mempool to be bundled
        # and inclusion onchain
        if (
            self.local_mempool_manager_v6 is not None and
            user_operation_hash in self.bundle_manager.user_operations_to_monitor_v6
        ):
            user_op = self.bundle_manager.user_operations_to_monitor_v6[
                user_operation_hash
            ]
            entrypoint = self.local_mempool_manager_v6.entrypoint
        elif user_operation_hash in self.bundle_manager.user_operations_to_monitor_v7:
            user_op = self.bundle_manager.user_operations_to_monitor_v7[
                user_operation_hash
            ]
            entrypoint = self.local_mempool_manager_v7.entrypoint
        elif user_operation_hash in self.bundle_manager.user_operations_to_monitor_v8:
            user_op = self.bundle_manager.user_operations_to_monitor_v8[
                user_operation_hash
            ]
            entrypoint = self.local_mempool_manager_v8.entrypoint
        elif user_operation_hash in self.bundle_manager.user_operations_to_monitor_v9:
            user_op = self.bundle_manager.user_operations_to_monitor_v9[
                user_operation_hash
            ]
            entrypoint = self.local_mempool_manager_v9.entrypoint
        else:
            return None

        user_operation_by_hash_json = {
            "userOperation": user_op.get_user_operation_json(),
            "entryPoint": entrypoint,
            "blockNumber": None,
            "blockHash": None,
            "transactionHash": user_op.attempted_bundle_transaction_hash,
        }
        return user_operation_by_hash_json

    async def _event_rpc_getUserOperationReceipt(
            self, req_arguments: list) -> dict | None:
        global user_operation_receipt_cache
        user_operation_hash = req_arguments[0]

        if not is_user_operation_hash(user_operation_hash):
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Missing/invalid userOpHash",
            )
        if user_operation_hash in user_operation_receipt_cache:
            return user_operation_receipt_cache[user_operation_hash]

        search_result = await search_user_operation_seen_cache(user_operation_hash)
        if search_result is not None:
            cached_block_hex, cached_entrypoint = search_result
        else:
            cached_block_hex, cached_entrypoint = None, None

        # See _event_rpc_getUserOperationByHash: ignore a cached v0.6 hint
        # when v6 is disabled in this process so we don't end up with an
        # empty task set.
        if (
            cached_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase
            and self.user_operation_handler_v6 is None
        ):
            cached_entrypoint = None

        user_operation_receipt_info_json_ops = []
        if (
            self.user_operation_handler_v6 is not None and
            (cached_entrypoint is None or cached_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase)
        ):
            user_operation_receipt_info_json_ops.append(asyncio.create_task(
                    self.user_operation_handler_v6.get_user_operation_receipt_rpc(
                        user_operation_hash,
                        LocalMempoolManagerV6.entrypoint,
                        cached_block_hex,
                    ))
                )

        if cached_entrypoint is None or cached_entrypoint == LocalMempoolManagerV9.entrypoint_lowercase:
            user_operation_receipt_info_json_ops.append(asyncio.create_task(
                self.user_operation_handler_v7v8v9.get_user_operation_receipt_rpc(
                    user_operation_hash,
                    LocalMempoolManagerV9.entrypoint,
                    cached_block_hex,
                ))
            )
        if cached_entrypoint is None or cached_entrypoint == LocalMempoolManagerV8.entrypoint_lowercase:
            user_operation_receipt_info_json_ops.append(asyncio.create_task(
                self.user_operation_handler_v7v8v9.get_user_operation_receipt_rpc(
                    user_operation_hash,
                    LocalMempoolManagerV8.entrypoint,
                    cached_block_hex,
                ))
            )
        if cached_entrypoint is None or cached_entrypoint == LocalMempoolManagerV7.entrypoint_lowercase:
            user_operation_receipt_info_json_ops.append(asyncio.create_task(
                self.user_operation_handler_v7v8v9.get_user_operation_receipt_rpc(
                    user_operation_hash,
                    LocalMempoolManagerV7.entrypoint,
                    cached_block_hex,
                ))
            )
        done, _ = await asyncio.wait(
            user_operation_receipt_info_json_ops,
            return_when=asyncio.FIRST_EXCEPTION
        )

        for res in done:
            excep = res.exception()
            # UserOpReceiptFoundException raised means a successful result was returned
            if isinstance(excep, UserOpReceiptFoundException):
                # clear cache if bigger than 10_000
                if len(user_operation_receipt_cache) > 10_000:
                    user_operation_receipt_cache = {}
                user_operation_receipt_cache[
                    user_operation_hash] = excep.user_op_receipt_result

                # there can only be one successful result, so return the first result
                return excep.user_op_receipt_result
            elif excep is not None:
                # reraise the exception if it is not UserOpReceiptFoundException
                raise excep
        return None

    async def _event_debug_bundler_sendBundleNow(self, _) -> str:
        await self.bundle_manager.send_next_bundle()

        return "ok"

    async def _event_voltaire_feesPerGas(self, _) -> dict:
        max_fee_per_gas_op = send_rpc_request_to_eth_client(
            self.ethereum_node_urls, "eth_gasPrice", None, None, "result"
        )

        # Computed once and reused below: this flag decides BOTH whether
        # tasks_arr gets the priority-fee task AND whether tasks[1] is
        # read after the gather — keeping the two in a single predicate
        # makes the one-task case unable to index past the list.
        skip_priority_fee = (
            self.chain_id == 999 or self.chain_id == 998 or  # HyperEVM
            self.chain_id == 42161 or self.chain_id == 421614  # Arbitrum
        )

        tasks_arr = [max_fee_per_gas_op]

        # skip eth_maxPriorityFeePerGas on HyperEVM and Arbitrum
        if not skip_priority_fee:
            max_priority_fee_per_gas_op = send_rpc_request_to_eth_client(
                self.ethereum_node_urls, "eth_maxPriorityFeePerGas", None, None, "result"
            )
            tasks_arr.append(max_priority_fee_per_gas_op)

        # Tip that recent blocks actually paid (eth_feeHistory), from the
        # cache shared with the bundle sender. Never raises; None when
        # the chain has no usable tip or the node did not answer.
        fee_history_tip_op = self.bundle_manager.fee_history_tips.get()

        *tasks, fee_history_tip = await asyncio.gather(
            *tasks_arr, fee_history_tip_op)

        max_fee_per_gas = int(tasks[0]["result"], 16)

        # HyperEVM and Arbitrum: eth_maxPriorityFeePerGas was skipped above,
        # so tasks only has one element; default the priority fee to 0.
        if skip_priority_fee:
            max_priority_fee_per_gas_with_buffer = "0x0"
        else:
            max_priority_fee_per_gas = int(tasks[1]["result"], 16)
            # Report the larger of the node's quote and the tip recent
            # blocks paid. The node's quote follows the cheapest
            # transactions of each block, which on mainnet can be a few
            # wei; a userop priced off it gives the bundler nothing to
            # bid with when its bundle does not land at that tip.
            if (
                fee_history_tip is not None
                and fee_history_tip.tip is not None
                and fee_history_tip.tip > max_priority_fee_per_gas
            ):
                # eth_gasPrice is the base fee plus the node's own tip
                # quote, so the fee cap has to grow by the same amount
                # or it would not leave room for the larger tip (and
                # could end up below maxPriorityFeePerGas).
                max_fee_per_gas += (
                    fee_history_tip.tip - max_priority_fee_per_gas)
                max_priority_fee_per_gas = fee_history_tip.tip
            max_priority_fee_per_gas_with_buffer = hex(math.ceil(
                max_priority_fee_per_gas * 1.2))  # 20% buffer

        max_fee_per_gas_with_buffer = hex(math.ceil(
            max_fee_per_gas * 1.2))  # 20% buffer

        return {
            "maxFeePerGas": max_fee_per_gas_with_buffer,
            "maxPriorityFeePerGas": max_priority_fee_per_gas_with_buffer,
        }

    async def _event_debug_bundler_clearState(self, _) -> str:

        if self.local_mempool_manager_v6 is not None:
            self.local_mempool_manager_v6.clear_user_operations()
        self.local_mempool_manager_v7.clear_user_operations()
        self.local_mempool_manager_v8.clear_user_operations()
        self.local_mempool_manager_v9.clear_user_operations()

        return "ok"

    async def _event_debug_bundler_dumpMempool(
            self, req_arguments: list) -> list[dict[str, str | None]]:
        input_entrypoint: Address = req_arguments[0]
        if isinstance(input_entrypoint, str):
            input_entrypoint = Address(input_entrypoint.lower())
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Invalid entrypoint",
            )

        if input_entrypoint == LocalMempoolManagerV9.entrypoint_lowercase:
            local_mempool = self.local_mempool_manager_v9
        elif input_entrypoint == LocalMempoolManagerV8.entrypoint_lowercase:
            local_mempool = self.local_mempool_manager_v8
        elif input_entrypoint == LocalMempoolManagerV7.entrypoint_lowercase:
            local_mempool = self.local_mempool_manager_v7
        elif (input_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase and
              self.local_mempool_manager_v6 is not None):
            local_mempool = self.local_mempool_manager_v6
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Unsupported entrypoint",
            )

        user_operations = local_mempool.get_all_user_operations()
        user_operations_json = [
            user_operation.get_user_operation_json()
            for user_operation in user_operations
        ]
        return user_operations_json

    async def _event_debug_bundler_setReputation(
            self, req_arguments: list) -> str:
        input_entrypoint: Address = req_arguments[1]
        if isinstance(input_entrypoint, str):
            input_entrypoint = Address(input_entrypoint.lower())
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Invalid entrypoint",
            )

        if input_entrypoint == LocalMempoolManagerV9.entrypoint_lowercase:
            local_mempool = self.local_mempool_manager_v9
        elif input_entrypoint == LocalMempoolManagerV8.entrypoint_lowercase:
            local_mempool = self.local_mempool_manager_v8
        elif input_entrypoint == LocalMempoolManagerV7.entrypoint_lowercase:
            local_mempool = self.local_mempool_manager_v7
        elif (input_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase and
              self.local_mempool_manager_v6 is not None):
            local_mempool = self.local_mempool_manager_v6
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Unsupported entrypoint",
            )

        entities_reputation = req_arguments[0]
        for entity_reputation in entities_reputation:
            entity = entity_reputation['address']
            ops_seen_hex = entity_reputation['opsSeen']
            ops_included_hex = entity_reputation['opsIncluded']

            if isinstance(ops_seen_hex, str):
                ops_seen = int(ops_seen_hex, 16)
            else:
                ops_seen = ops_seen_hex

            if isinstance(ops_included_hex, str):
                ops_included = int(ops_included_hex, 16)
            else:
                ops_included = ops_included_hex

            local_mempool.reputation_manager.set_reputation(
                    entity, ops_seen, ops_included)

        return "ok"

    async def _event_debug_bundler_clearReputation(self, _: list) -> str:
        self.local_mempool_manager_v9.reputation_manager.clear_all_repuations()
        self.local_mempool_manager_v8.reputation_manager.clear_all_repuations()
        self.local_mempool_manager_v7.reputation_manager.clear_all_repuations()
        if self.local_mempool_manager_v6 is not None:
            self.local_mempool_manager_v6.reputation_manager.clear_all_repuations()

        return "ok"

    async def _event_debug_bundler_dumpReputation(
            self, req_arguments: list) -> list[dict[str, str]]:
        input_entrypoint: Address = req_arguments[0]
        if isinstance(input_entrypoint, str):
            input_entrypoint = Address(input_entrypoint.lower())
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Invalid entrypoint",
            )

        if input_entrypoint == LocalMempoolManagerV9.entrypoint_lowercase:
            local_mempool = self.local_mempool_manager_v9
        elif input_entrypoint == LocalMempoolManagerV8.entrypoint_lowercase:
            local_mempool = self.local_mempool_manager_v8
        elif input_entrypoint == LocalMempoolManagerV7.entrypoint_lowercase:
            local_mempool = self.local_mempool_manager_v7
        elif (input_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase and
              self.local_mempool_manager_v6 is not None):
            local_mempool = self.local_mempool_manager_v6
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Unsupported entrypoint",
            )

        entities_reputation_json = (
            local_mempool.reputation_manager.get_entities_reputation_json()
        )
        return entities_reputation_json

    async def _event_debug_bundler_getStakeStatus(
            self, req_arguments: list) -> dict:
        address = req_arguments[0]
        input_entrypoint: Address = req_arguments[1]
        if isinstance(input_entrypoint, str):
            input_entrypoint = Address(input_entrypoint.lower())
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Invalid entrypoint",
            )

        if input_entrypoint == LocalMempoolManagerV9.entrypoint_lowercase:
            entrypoint = LocalMempoolManagerV9.entrypoint
            local_mempool = self.local_mempool_manager_v9
        elif input_entrypoint == LocalMempoolManagerV8.entrypoint_lowercase:
            entrypoint = LocalMempoolManagerV8.entrypoint
            local_mempool = self.local_mempool_manager_v8
        elif input_entrypoint == LocalMempoolManagerV7.entrypoint_lowercase:
            entrypoint = LocalMempoolManagerV7.entrypoint
            local_mempool = self.local_mempool_manager_v7
        elif (input_entrypoint == LocalMempoolManagerV6.entrypoint_lowercase and
              self.local_mempool_manager_v6 is not None):
            entrypoint = LocalMempoolManagerV6.entrypoint
            local_mempool = self.local_mempool_manager_v6
        else:
            raise ValidationException(
                ValidationExceptionCode.InvalidFields,
                "Unsupported entrypoint",
            )
        (
            _, _, stake, unstake_delay_sec, _
        ) = await get_deposit_info(address, entrypoint, self.ethereum_node_urls)

        return {
            "stakeInfo": {
                "addr": address,
                "stake": str(stake),
                "unstakeDelaySec": str(unstake_delay_sec),
            },
            "isStaked": local_mempool.is_staked(stake, unstake_delay_sec)
        }

    async def _event_debug_bundler_setBundlingMode(
            self, req_arguments: list) -> str:
        mode = req_arguments[0]
        # bundling is set to manual by using the --debug flag
        return "OK"


async def exception_handler_decorator(
    response_function, rpc_call_request: dict
) -> dict:
    try:
        rpc_call_response = await response_function(rpc_call_request)
    except (ExecutionException, ValidationException) as excp:
        rpc_call_response = {"payload": excp, "is_error": True}
    except GasPriceUnavailableError as excp:
        # Gas-price cache never populated (eth node unreachable since
        # startup). Not a bundler bug — tell the submitter what happened
        # instead of the generic "Unexpected Error".
        logging.error(str(excp))
        rpc_call_response = {
            "payload": OtherJsonRpcErrorException(
                OtherJsonRpcErrorCode.InternalError, str(excp)
            ),
            "is_error": True
        }
    except ValueError as excp:
        logging.error(str(excp))
        rpc_call_response = {
            "payload": OtherJsonRpcErrorException(
                OtherJsonRpcErrorCode.InternalError,
                "Unexpected Error"
            ),
            "is_error": True
        }
    except Exception as excp:
        logging.error(traceback.format_exc())
        logging.error(str(excp))
        rpc_call_response = {
            "payload": OtherJsonRpcErrorException(
                OtherJsonRpcErrorCode.InternalError,
                "Unexpected Error"
            ),
            "is_error": True
        }
    except:
        logging.error(traceback.format_exc())
        rpc_call_response = {
            "payload": OtherJsonRpcErrorException(
                OtherJsonRpcErrorCode.InternalError,
                "Unexpected Error"
            ),
            "is_error": True
        }

    return rpc_call_response
