"""Names for Solidity custom errors that accounts, paymasters and the
contracts they call commonly revert with.

Revert data of a custom error is its 4-byte selector followed by the ABI
encoded arguments, so the name is only recoverable when the signature is
known. Signatures listed here are matched on the selector alone: a different
error that shares a selector would be reported under the listed name, which
is why the message always carries the selector and the raw data too.

Each signature was taken from a public signature database for a selector seen
in reverts, and kept only if it hashes back to that selector.
"""
from eth_utils import keccak

CUSTOM_ERROR_SIGNATURES = (
    "AccessControlUnauthorizedAccount(address,bytes32)",
    "AccessManagedUnauthorized(address)",
    "AccountAccessUnauthorized()",
    "AllowanceExpired(uint256)",
    "BadPaymasterData()",
    "BadSignature()",
    "BundlerNotAllowed(address)",
    "CallerNotSignedUser()",
    "CallFailed(bytes)",
    "CANNOT_TRANSFER_TO_SELF()",
    "DeadlinePassed(uint256)",
    "DecodingError()",
    "DeploymentFailed()",
    "DiamondFunctionDoesNotExist()",
    "ECDSAInvalidSignature()",
    "ECDSAInvalidSignatureLength(uint256)",
    "ECDSAInvalidSignatureS(bytes32)",
    "Eip7702SenderWithoutCode(address)",
    "ERC20InsufficientAllowance(address,uint256,uint256)",
    "ERC20InsufficientBalance(address,uint256,uint256)",
    "ERC20TransferFailed()",
    "ERC721InsufficientApproval(address,uint256)",
    "ExecuteError(uint256,bytes)",
    "ExecutionFailed()",
    "ExecutionFailed(uint256,bytes)",
    "FailedCall()",
    "FailedInnerCall()",
    "FnSelectorNotRecognized()",
    "GasCostTooHigh()",
    "HashMismatch(bytes32,bytes32)",
    "HealthFactorNotBelowThreshold()",
    "InsufficientAllowance()",
    "InsufficientAmount()",
    "InsufficientBalance()",
    "InsufficientBalance(uint256)",
    "InsufficientBorrowAllowance(address,uint256,uint256)",
    "InsufficientFunds()",
    "InsufficientToken()",
    "IntentAlreadySettled(bytes32)",
    "Invalid4337ExecutionSelector()",
    "InvalidAmount()",
    "InvalidBips()",
    "InvalidCaller()",
    "InvalidCommandType(uint256)",
    "InvalidDeadline()",
    "InvalidEthSender()",
    "InvalidExecutionFunction(bytes4)",
    "InvalidInterestRateModeSelected()",
    "InvalidMerkleProofLength(uint256,uint256)",
    "InvalidMsgValue(uint256)",
    "InvalidPaymasterData()",
    "InvalidPaymasterData(uint256)",
    "InvalidPaymasterDataLength()",
    "InvalidPaymasterDataLength(uint256)",
    "InvalidPermissionId(bytes32)",
    "InvalidQuoteTimestamp()",
    "InvalidSelector()",
    "InvalidSignature()",
    "InvalidSignatureS()",
    "InvalidSignatureType()",
    "InvalidSigner()",
    "InvalidUserOperationData()",
    "InvalidUserOpSender(address)",
    "LBRouter__SenderIsNotWNATIVE()",
    "LengthMismatch()",
    "LtvValidationFailed()",
    "MerkleDepthTooLarge(uint256)",
    "MissingProposalCommitment()",
    "NoDebtOfSelectedType()",
    "NoPoliciesSet(bytes32)",
    "NotAllowed()",
    "NotAuthorized()",
    "NotEnoughAvailableUserBalance()",
    "NotEntryPoint()",
    "NotFoundSelector()",
    "NotFromEntryPoint(address,address,address)",
    "NotImplementedError(bytes4)",
    "NotOwner()",
    "OnlyEntryPoint()",
    "OnlyMaintainer()",
    "OnlyPublisher()",
    "OnlyWETH()",
    "OwnerQueryForNonexistentToken()",
    "PayloadTooLarge(uint256,uint256)",
    "PaymasterAndDataLengthInvalid()",
    "PaymasterAndDataLengthMismatch(uint256,uint256)",
    "PaymasterDataLengthInvalid()",
    "PaymasterModeInvalid()",
    "PaymasterSignatureLengthInvalid()",
    "PaymasterValidationNotEnabled(bytes32)",
    "PinRequired()",
    "PolicyViolation(bytes32,address)",
    "PPv2Paymaster_UnknownStateRoot()",
    "ProfileExists(uint256)",
    "Router__OnlyWnative()",
    "SafeERC20FailedOperation(address)",
    "SelfLiquidation()",
    "SenderNotAllowed(address)",
    "SignatureExpired(uint256)",
    "SignerNotActive(address)",
    "SliceOutOfBounds()",
    "TransactionDeadlinePassed()",
    "TransferFailed()",
    "TransferFromFailed()",
    "TransferFromReverted()",
    "Unauthorized()",
    "UNAUTHORIZED_SENDER()",
    "UnauthorizedCallContext()",
    "UnauthorizedCaller()",
    "UnderlyingBalanceZero()",
    "UnrecognizedFunction(bytes4)",
    "UnregisteredAccount(address)",
    "UnsupportedEntryPoint()",
    "UnsupportedExecutionFunction(bytes4)",
    "UnsupportedToken(address)",
    "ZeroAddress()",
    "ZeroAmount()",
)


def _selector(signature: str) -> bytes:
    return keccak(text=signature)[:4]


def _argument_types(signature: str) -> tuple[str, ...]:
    arguments = signature[signature.index("(") + 1:-1]
    return tuple(arguments.split(",")) if arguments else ()


# selector -> (error name, ABI types of its arguments)
CUSTOM_ERRORS: dict[bytes, tuple[str, tuple[str, ...]]] = {
    _selector(signature): (
        signature[:signature.index("(")], _argument_types(signature)
    )
    for signature in CUSTOM_ERROR_SIGNATURES
}
