// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.28;

import {IProofVerifier} from "./IProofVerifier.sol";

/// @title LocalDevProofVerifier — NOT A PROOF SYSTEM. Local development chain only.
/// @notice Accepts `proof == keccak256("ff-dev-proof/v1" ‖ piHash)`, so tests can exercise the
///         accept and reject paths of SettlementVerifier before a real compressor exists.
///         It refuses to deploy, and refuses to verify, on any chain other than the local
///         development chain (chain id 31337).
contract LocalDevProofVerifier is IProofVerifier {
    error NotLocalChain(uint256 chainId);

    constructor() {
        if (block.chainid != 31337) revert NotLocalChain(block.chainid);
    }

    function verify(bytes calldata proof, bytes32 piHash) external view returns (bool) {
        if (block.chainid != 31337) revert NotLocalChain(block.chainid);
        return proof.length == 32 && bytes32(proof) == keccak256(abi.encodePacked("ff-dev-proof/v1", piHash));
    }
}
