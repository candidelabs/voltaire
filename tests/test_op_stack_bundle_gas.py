"""On OP-stack chains the L1 data fee is quoted inside preVerificationGas
(l1_fee / l2_gas_price) but is charged by the chain on top of the
transaction's gas, so the bundle transaction must not carry it in its gas
limit. With a tiny L2 gas price (op sepolia) the conversion reaches tens of
millions of gas and a bundle carrying it is rejected by every node with
"exceeds block gas limit" / "gas limit too high"."""
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from voltaire_bundler.bundle.bundle_manager import BundlerManager
from voltaire_bundler.bundle.exceptions import ValidationException
from voltaire_bundler.gas import eip8037
from voltaire_bundler.gas.gas_manager_v7v8v9 import GasManagerV7V8V9
from voltaire_bundler.gas.gas_price_cache import GasPriceCache
from voltaire_bundler.user_operation.user_operation_v7v8v9 import \
    UserOperationV7V8V9

OP_SEPOLIA = 11155420
ARBITRUM_ONE = 42161
SEPOLIA = 11155111
NODE = ["http://localhost:8545"]
BUNDLER = "0x3Cfdc212769c890907bcE93d3d8c2C53De6a7a89"
ENTRYPOINT = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
SENDER = "0xE96E4060Ff401b702f9b229087C9cfA2Af056C1f"
# the preVerificationGas of the op sepolia operation that could not be
# bundled: ~67.7M, nearly all of it the L1 data fee in L2 gas units
L1_HEAVY_PVG = 0x4099f65
CGL, VGL = 0x9d20, 0x1da59


def _op(pvg: int) -> UserOperationV7V8V9:
    return UserOperationV7V8V9({
        "sender": SENDER, "nonce": "0xb03b", "callData": "0x" + "ab" * 516,
        "callGasLimit": hex(CGL), "verificationGasLimit": hex(VGL),
        "preVerificationGas": hex(pvg), "maxFeePerGas": "0x1250ac",
        "maxPriorityFeePerGas": "0x124f80", "signature": "0x" + "11" * 77,
        "factory": None, "factoryData": None, "paymaster": None,
        "paymasterVerificationGasLimit": None,
        "paymasterPostOpGasLimit": None, "paymasterData": None,
        "eip7702Auth": None,
    })


def _gas_manager(chain_id: int) -> GasManagerV7V8V9:
    return GasManagerV7V8V9(
        NODE, chain_id, BUNDLER, False, 10_000_000, 30_000_000,
        GasPriceCache(NODE, chain_id, False, 10.0))


def _bundle_manager(chain_id: int) -> BundlerManager:
    manager = object.__new__(BundlerManager)
    manager.chain_id = chain_id
    manager.bundle_gas_estimation_multiplier = 1.1
    manager.conditional_rpc = None
    manager.ethereum_node_urls = NODE
    manager.user_operations_to_ban = {}
    manager.local_mempool_manager_v9 = SimpleNamespace(entrypoint="0x" + "09" * 20)
    manager.local_mempool_manager_v8 = SimpleNamespace(entrypoint="0x" + "08" * 20)
    manager.local_mempool_manager_v7 = SimpleNamespace(
        entrypoint=ENTRYPOINT,
        user_operation_handler=SimpleNamespace(
            gas_manager=_gas_manager(chain_id)))
    return manager


async def _bundle_gas_limit(chain_id: int, op: UserOperationV7V8V9) -> int:
    manager = _bundle_manager(chain_id)

    async def ok(nodes_urls, method, params, *args):
        """The pre-check succeeds."""
        return {"result": "0x"}

    with patch(
        "voltaire_bundler.bundle.bundle_manager.send_rpc_request_to_eth_client",
        new_callable=AsyncMock, side_effect=ok,
    ):
        _, bundle_gas_limit, _, _ = \
            await manager.create_bundle_calldata_and_estimate_gas(
                [op], BUNDLER, ENTRYPOINT, 0)
    assert bundle_gas_limit is not None
    return bundle_gas_limit


@pytest.mark.asyncio
async def test_op_stack_bundle_does_not_carry_the_l1_fee_gas():
    """The bundle of an operation whose preVerificationGas is ~67.7M of L1
    fee is sent with the gas it really needs, far below the block gas
    limit and the 2**24 transaction gas cap."""
    op = _op(L1_HEAVY_PVG)
    gas_used = _gas_manager(OP_SEPOLIA).calc_base_preverification_gas(op)
    bundle_gas_limit = await _bundle_gas_limit(OP_SEPOLIA, op)
    assert bundle_gas_limit < 1_000_000
    # still covers the operation's limits and its real overhead
    assert bundle_gas_limit >= CGL + VGL + gas_used


@pytest.mark.asyncio
async def test_op_stack_bundle_gas_is_bounded_by_the_operation_pvg():
    """An operation accepted with less preVerificationGas than the
    bundler's own overhead figure (tolerance) doesn't add more than it
    declared."""
    op = _op(1_000)
    assert await _gas_manager(OP_SEPOLIA).bundle_gas_for_pre_verification_gas(
        op, ENTRYPOINT) == 1_000


@pytest.mark.asyncio
@pytest.mark.parametrize("chain_id", [SEPOLIA, ARBITRUM_ONE])
async def test_other_chains_keep_the_whole_pvg_in_the_bundle_gas(chain_id):
    """Elsewhere preVerificationGas is carried in full: on Arbitrum the L1
    component is part of the gas the transaction must provide."""
    op = _op(L1_HEAVY_PVG)
    assert await _gas_manager(chain_id).bundle_gas_for_pre_verification_gas(
        op, ENTRYPOINT) == L1_HEAVY_PVG
    assert await _bundle_gas_limit(chain_id, op) > L1_HEAVY_PVG


# ------------------------------------------------------------- --eip8037

def _eip8037_with_deposit(deposit_hex: str):
    """--eip8037 on, with the sender's EntryPoint deposit (read to price
    the zero-deposit refund) answered as ``deposit_hex``."""
    async def deposit(nodes_urls, method, params, *args):
        return {"result": deposit_hex}

    return patch.object(eip8037, "enabled", True), patch(
        "voltaire_bundler.gas.gas_manager.send_rpc_request_to_eth_client",
        new_callable=AsyncMock, side_effect=deposit,
    )


@pytest.fixture
def eip8037_enabled():
    """--eip8037 on, the sender's EntryPoint deposit funded."""
    flag, rpc = _eip8037_with_deposit(hex(10**18))
    with flag, rpc:
        yield


@pytest.fixture
def eip8037_zero_deposit():
    """--eip8037 on, the sender's EntryPoint deposit zero."""
    flag, rpc = _eip8037_with_deposit("0x0")
    with flag, rpc:
        yield


@pytest.mark.asyncio
async def test_op_stack_bundle_gas_carries_the_zero_deposit_refund(
    eip8037_zero_deposit,
):
    """The refund that re-creates a zero-deposit sender's slot is gas the
    bundle really burns, so it is carried on top of the base overhead, and
    still never beyond the operation's own preVerificationGas."""
    gas_manager = _gas_manager(OP_SEPOLIA)
    op = _op(L1_HEAVY_PVG)
    base = gas_manager.calc_base_preverification_gas(op)
    carried = await gas_manager.bundle_gas_for_pre_verification_gas(
        op, ENTRYPOINT)
    assert carried == base + eip8037.ZERO_DEPOSIT_REFUND_GAS
    assert carried <= op.pre_verification_gas
    # capped by a preVerificationGas between the two figures
    capped = _op(base + 1)
    assert await gas_manager.bundle_gas_for_pre_verification_gas(
        capped, ENTRYPOINT) == base + 1


@pytest.mark.asyncio
async def test_op_stack_bundle_gas_has_no_refund_for_a_funded_sender(
    eip8037_enabled,
):
    gas_manager = _gas_manager(OP_SEPOLIA)
    op = _op(L1_HEAVY_PVG)
    assert await gas_manager.bundle_gas_for_pre_verification_gas(
        op, ENTRYPOINT) == gas_manager.calc_base_preverification_gas(op)


@pytest.mark.asyncio
async def test_eip8037_fit_check_ignores_the_l1_fee_gas(eip8037_enabled):
    """The 2**24 cap bounds what the bundle transaction carries, so an
    OP-stack operation whose preVerificationGas is mostly L1 fee fits; the
    same figure on a chain where it is carried in full doesn't."""
    op = _op(L1_HEAVY_PVG)
    carried = await _gas_manager(
        OP_SEPOLIA).bundle_gas_for_pre_verification_gas(op, ENTRYPOINT)
    eip8037.check_operation_fits(op, carried)
    assert eip8037.operation_bundle_gas(op, carried) < 1_000_000
    with pytest.raises(ValidationException):
        eip8037.check_operation_fits(
            op,
            await _gas_manager(SEPOLIA).bundle_gas_for_pre_verification_gas(
                op, ENTRYPOINT))
    with pytest.raises(ValidationException):
        eip8037.check_operation_fits(op)


@pytest.mark.asyncio
async def test_eip8037_packing_bound_covers_the_op_stack_bundle_gas(
    eip8037_enabled,
):
    """Packing must never undershoot the gas limit the bundle manager
    sets, with the chain-aware preVerificationGas on both sides."""
    op = _op(L1_HEAVY_PVG)
    carried = await _gas_manager(
        OP_SEPOLIA).bundle_gas_for_pre_verification_gas(op, ENTRYPOINT)
    bound = eip8037.BUNDLE_OVERHEAD_GAS + eip8037.operation_bundle_gas(
        op, carried)
    assert bound <= eip8037.TX_GAS_LIMIT_CAP
    assert bound >= await _bundle_gas_limit(OP_SEPOLIA, op)
