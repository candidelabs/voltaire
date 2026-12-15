"""decode_revert_bytes: naming the custom errors listed in
user_operation/custom_errors.py, next to Error(string) and Panic(uint256)."""
import pytest
from eth_abi import encode
from eth_utils import keccak

from voltaire_bundler.user_operation.custom_errors import (
    CUSTOM_ERROR_SIGNATURES, CUSTOM_ERRORS)
from voltaire_bundler.user_operation.user_operation_handler import \
    decode_revert_bytes


def revert_data(signature: str, types: list[str], values: list) -> bytes:
    return keccak(text=signature)[:4] + encode(types, values)


def raw(data: bytes) -> str:
    """The part every non Error/Panic message ends with."""
    return f" revert (selector 0x{data[:4].hex()}): 0x{data.hex()}"


def test_failed_call_is_named():
    # OpenZeppelin's FailedCall(), e.g. an account forwarding more ETH than
    # it holds once the prefund is paid
    assert decode_revert_bytes(bytes.fromhex("d6bda275")) == (
        "FailedCall() revert (selector 0xd6bda275): 0xd6bda275"
    )


def test_uint_argument_is_decoded():
    data = revert_data("ECDSAInvalidSignatureLength(uint256)", ["uint256"], [64])
    assert data[:4].hex() == "fce698f7"
    assert decode_revert_bytes(data) == (
        "ECDSAInvalidSignatureLength(64)" + raw(data)
    )


def test_address_argument_is_decoded():
    bundler = "0x3cfdc212769c890907bce93d3d8c2c53de6a7a89"
    data = revert_data("BundlerNotAllowed(address)", ["address"], [bundler])
    assert decode_revert_bytes(data) == (
        f"BundlerNotAllowed({bundler})" + raw(data)
    )


def test_fixed_bytes_argument_is_hex():
    data = revert_data(
        "UnsupportedExecutionFunction(bytes4)",
        ["bytes4"],
        [bytes.fromhex("e9ae5c53")],
    )
    assert decode_revert_bytes(data) == (
        "UnsupportedExecutionFunction(0xe9ae5c53)" + raw(data)
    )


def test_several_arguments_with_dynamic_bytes():
    inner = bytes.fromhex("d6bda275")
    data = revert_data(
        "ExecuteError(uint256,bytes)", ["uint256", "bytes"], [1, inner])
    assert decode_revert_bytes(data) == (
        "ExecuteError(1, 0xd6bda275)" + raw(data)
    )


def test_undecodable_arguments_keep_the_name_without_arguments():
    # InsufficientBalance(uint256) without its argument
    truncated = bytes.fromhex("92665351") + b"\x01"
    assert decode_revert_bytes(truncated) == (
        "InsufficientBalance revert (selector 0x92665351): 0x9266535101"
    )
    # an address with dirty upper bytes is not a valid encoding
    dirty = keccak(text="BundlerNotAllowed(address)")[:4] + b"\xff" * 32
    assert decode_revert_bytes(dirty) == "BundlerNotAllowed" + raw(dirty)


def test_surplus_data_stays_in_the_message():
    # ABI decoding ignores bytes after the arguments; the raw data shows them
    data = bytes.fromhex("d6bda275") + b"\xff" * 32
    assert decode_revert_bytes(data) == "FailedCall()" + raw(data)
    assert decode_revert_bytes(data).endswith("ff" * 32)


def test_unlisted_selector_stays_unknown():
    assert decode_revert_bytes(bytes.fromhex("deadbeef")) == (
        "unknown revert (selector 0xdeadbeef): 0xdeadbeef"
    )
    assert decode_revert_bytes(b"\xde\xad") == (
        "unknown revert (selector 0xdead): 0xdead"
    )


def test_error_string_and_panic_are_unchanged():
    error = bytes.fromhex("08c379a0") + encode(["string"], ["AA23 reverted"])
    assert decode_revert_bytes(error) == "AA23 reverted"
    panic = bytes.fromhex("4e487b71") + encode(["uint256"], [0x11])
    assert decode_revert_bytes(panic) == (
        "panic: arithmetic overflow/underflow (0x11)"
    )
    assert decode_revert_bytes(b"") == "no revert data"


def test_table_has_no_duplicate_or_reserved_selectors():
    assert len(CUSTOM_ERRORS) == len(CUSTOM_ERROR_SIGNATURES)
    # decoded before the table is consulted
    assert bytes.fromhex("08c379a0") not in CUSTOM_ERRORS  # Error(string)
    assert bytes.fromhex("4e487b71") not in CUSTOM_ERRORS  # Panic(uint256)
    # dispatched on by the gas managers before the table is consulted
    for selector in (
        "220266b6",  # FailedOp
        "65c8fd4d",  # FailedOpWithRevert
        "deb13018",  # SimulationResult
        "22cf94e6",  # EstimateCallGasContinuation
        "59f233d2",  # EstimateCallGasRevertAtMax
    ):
        assert bytes.fromhex(selector) not in CUSTOM_ERRORS


@pytest.mark.parametrize("signature", CUSTOM_ERROR_SIGNATURES)
def test_every_listed_error_decodes(signature: str):
    name, argument_types = CUSTOM_ERRORS[keccak(text=signature)[:4]]
    samples = {
        "address": "0x" + "11" * 20,
        "uint256": 7,
        "bytes32": b"\x22" * 32,
        "bytes4": b"\x33" * 4,
        "bytes": b"\x44" * 5,
    }
    values = [samples[t] for t in argument_types]
    data = revert_data(signature, list(argument_types), values)
    decoded = decode_revert_bytes(data)
    # the arguments decoded: the name is followed by them, not by " revert"
    assert decoded.startswith(name + "(")
    assert decoded.endswith(")" + raw(data))
