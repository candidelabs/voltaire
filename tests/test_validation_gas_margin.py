"""
Unit tests for the 2000 gas validation margin of
ValidationManagerV7V8V9.validate_user_operation.

From EntryPoint v0.7 on, preOpGas covers the account's and the paymaster's
validation, and each runs under its own limit. The margin is therefore taken
against verificationGasLimit + paymasterVerificationGasLimit, so an operation
whose paymaster does most of the validation work is not refused.

Lives at the tests/ top level on purpose: tests/v6/conftest.py autouses
geth-docker + bundler fixtures for every module in that directory, and
these are pure unit tests with the simulation mocked.
"""

import pytest
from unittest.mock import AsyncMock, patch

from voltaire_bundler.bundle.exceptions import ValidationException
from voltaire_bundler.user_operation.models import (
    PaymasterValidationData, ReturnInfoV7, SenderValidationData)
from voltaire_bundler.user_operation.user_operation_v7v8v9 import UserOperationV7V8V9
from voltaire_bundler.validation.validation_manager_v7v8v9 import (
    ValidationManagerV7V8V9)


ENTRYPOINT_V7 = "0x0000000071727De22E5E9d8BAf0edAc6f37da032"
BUNDLER_ADDRESS = "0x0000000000000000000000000000000000000001"
SENDER = "0x7e25461EEE6853f89e5bA2bDf87F47a8965EbE04"
PAYMASTER = "0x9A676e781A523b5d0C0e43731313A708CB607508"
CHAIN_ID = 11155111

PRE_VERIFICATION_GAS = 50_000
NOW = 1_800_000_000
FAR_FUTURE = 2**48 - 1


def _make_user_operation(verification_gas_limit: int,
                         paymaster_verification_gas_limit: int | None):
    with_paymaster = paymaster_verification_gas_limit is not None
    return UserOperationV7V8V9({
        "sender": SENDER,
        "nonce": "0x4a",
        "callData": "0x",
        "callGasLimit": hex(50_000),
        "verificationGasLimit": hex(verification_gas_limit),
        "preVerificationGas": hex(PRE_VERIFICATION_GAS),
        "maxFeePerGas": hex(10**9),
        "maxPriorityFeePerGas": hex(10**9),
        "signature": "0x" + "00" * 65,
        "factory": None,
        "factoryData": None,
        "paymaster": PAYMASTER if with_paymaster else None,
        "paymasterVerificationGasLimit": (
            hex(paymaster_verification_gas_limit) if with_paymaster else None),
        "paymasterPostOpGasLimit": hex(50_000) if with_paymaster else None,
        "paymasterData": "0x" if with_paymaster else None,
        "eip7702Auth": None,
    })


async def _validate(user_operation, validation_gas: int):
    """Run validate_user_operation in unsafe mode against a simulation that
    reports `validation_gas` spent on validation (account + paymaster)."""
    manager = ValidationManagerV7V8V9(
        object(), ["http://localhost:8545"], BUNDLER_ADDRESS, CHAIN_ID,
        True, False, 10, 10, ["http://localhost:8545"])
    return_info = ReturnInfoV7(
        pre_op_gas=validation_gas + PRE_VERIFICATION_GAS,
        prefund=0,
        sender_validation_data=SenderValidationData(False, None, FAR_FUTURE, 0),
        paymaster_validation_data=PaymasterValidationData(False, FAR_FUTURE, 0),
        paymaster_context=b"",
    )
    decoded = (return_info, None, None, None, None, 1, NOW, "0x" + "00" * 32)
    with patch.object(
        manager, "simulate_validation_without_tracing",
        new_callable=AsyncMock, return_value="0x",
    ), patch.object(
        ValidationManagerV7V8V9, "decode_validation_result",
        return_value=decoded,
    ):
        return await manager.validate_user_operation(
            user_operation, ENTRYPOINT_V7, "0x1", None, 0, 0)


@pytest.mark.asyncio
async def test_paymaster_limit_counts_towards_the_margin():
    """The case from the report: the paymaster does most of the validation
    work under its own limit, far more than the account's limit alone."""
    user_operation = _make_user_operation(250_000, 1_000_000)
    await _validate(user_operation, validation_gas=617_000)


@pytest.mark.asyncio
async def test_margin_is_2000_gas_over_both_limits():
    user_operation = _make_user_operation(250_000, 1_000_000)
    await _validate(user_operation, validation_gas=1_248_000)
    with pytest.raises(ValidationException, match="has only 1999"):
        await _validate(user_operation, validation_gas=1_248_001)


@pytest.mark.asyncio
async def test_without_a_paymaster_the_margin_is_against_the_account_limit():
    user_operation = _make_user_operation(250_000, None)
    await _validate(user_operation, validation_gas=248_000)
    with pytest.raises(ValidationException, match="has only 1999"):
        await _validate(user_operation, validation_gas=248_001)
