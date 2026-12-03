"""EntryPoint v0.6 bundle gas: after validation, innerHandleOp requires
gasleft() >= callGasLimit + verificationGasLimit + 5000 and aborts the
whole bundle with "AA95 out of gas" otherwise, so a bundle has to carry
verificationGasLimit twice for an operation without a paymaster."""
from voltaire_bundler.user_operation.user_operation_v6 import UserOperationV6

SENDER = "0x" + "11" * 20
PAYMASTER = "0x" + "22" * 20
VGL, CGL, PVG = 1_889_934, 65_701, 59_192


def _op_v6(paymaster_and_data="0x"):
    return UserOperationV6({
        "sender": SENDER, "nonce": "0x0", "initCode": "0x",
        "callData": "0x", "callGasLimit": hex(CGL),
        "verificationGasLimit": hex(VGL), "preVerificationGas": hex(PVG),
        "maxFeePerGas": "0x1e", "maxPriorityFeePerGas": "0x3",
        "paymasterAndData": paymaster_and_data,
        "signature": "0x" + "11" * 65,
    })


def test_bundle_gas_covers_inner_handle_op_check_without_paymaster():
    """Validation using the whole verificationGasLimit still leaves what
    innerHandleOp requires."""
    op = _op_v6()
    bundle_gas = op.get_max_gas_without_pre_verification_gas()
    assert bundle_gas == 2 * VGL + CGL
    assert bundle_gas - VGL >= CGL + VGL


def test_bundle_gas_with_paymaster_is_unchanged():
    op = _op_v6(paymaster_and_data=PAYMASTER)
    assert op.get_max_gas_without_pre_verification_gas() == 3 * VGL + CGL


def test_prefund_still_counts_verification_gas_once_without_paymaster():
    """get_max_cost mirrors the EntryPoint's requiredPrefund, which is not
    the gas the bundle has to carry."""
    op = _op_v6()
    assert op.get_max_gas_with_pre_verification_gas() == VGL + CGL + PVG
