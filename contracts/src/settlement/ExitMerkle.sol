// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.24;

/// @title ExitMerkle — membership check used by ISettlementVerifier.exitWithdraw (Family 4).
/// @notice Mirrored byte-for-byte by ts/settlement-client.ts (exitLeaf, verifyMembership) so a client
///         can check its cached proof against Σ BEFORE spending gas. Phase 3 Foundry test: parity
///         against the TypeScript vectors in golden/exit-merkle.json (see test/ExitMerkle.t.sol).
/// @dev Leaf is domain-separated (0x00) from internal nodes (0x01) to prevent second-preimage
///      attacks; internal nodes hash sorted pairs so proofs carry no direction bits.
library ExitMerkle {
    /// @dev One leaf per (account, asset, domain). The circuit emits the matching nullifier,
    ///      bound to (account, asset, domain, exitEpoch), so each balance can be claimed once.
    function leaf(address account, address asset, uint32 domain, uint256 available, uint256 locked) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(bytes1(0x00), account, asset, domain, available, locked));
    }

    function node(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(bytes1(0x01), a, b)) : keccak256(abi.encodePacked(bytes1(0x01), b, a));
    }

    function verify(bytes32 root, bytes32 leafHash, bytes32[] calldata proof) internal pure returns (bool) {
        bytes32 h = leafHash;
        for (uint256 i = 0; i < proof.length; ++i) h = node(h, proof[i]);
        return h == root;
    }
}
