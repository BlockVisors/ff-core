// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.28;

/// @notice Succinct-proof verifier slot. The real verifier (constant proof size and verification
///         cost) comes from the compressor the cryptographer selects (A9). Its single public input
///         is the window public-input hash computed by SettlementVerifier.
interface IProofVerifier {
    function verify(bytes calldata proof, bytes32 piHash) external view returns (bool);
}
