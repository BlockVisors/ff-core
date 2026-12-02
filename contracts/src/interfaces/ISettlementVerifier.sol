// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.24;

/// @title ISettlementVerifier — streaming ZK settlement anchor + forced inclusion + Exit Mode (Family 4).
/// @notice Base (D18). Proofs attest SAFETY properties only (authorization, nonces, SMT updates,
///         non-negativity, limits, conservation). Verification has constant proof size and
///         verification cost; modeled ~300,000 gas per proof amortized over the window, before
///         calldata/DA. Measured figures replace the model once a compressor exists (A9).
/// @dev QC = 2f+1 secp256k1 replica signatures (EIP-191) over the window public-input hash,
///      which binds batch_chain_commitment and every other public input (D22, n = 4 in v1).
///
///      Phase 4 changes from the p9 draft (2026-11-30), all additive except exitWithdraw's
///      nullifier check:
///      1. ProofSubmission gains `exitRoot` (the keccak exit tree clients cache; Σ itself uses the
///         arithmetic-friendly hash, so Exit Mode cannot open Σ directly on an EVM chain) and
///         `forcedProcessed` (how many queued forced-inclusion entries the window covered, FIFO).
///      2. submitProof takes the window's withdrawals so the contract can recompute the
///         withdrawal chain head and pay them out.
///      4. enqueueForced takes a refundable bond and caps pending entries per account, so the
///         queue cannot be flooded for free to force Exit Mode (refund via claimRefund).
///      3. exitWithdraw recomputes the nullifier from (account, asset, domain, exitEpoch) and
///         rejects any other value. With an opaque caller-chosen nullifier, one leaf could be
///         claimed repeatedly under fresh nullifiers.
interface ISettlementVerifier {
    struct ProofSubmission {
        uint64  windowId;
        bytes32 sigmaPrev;              // must equal stored Σ
        bytes32 sigmaNext;
        bytes32 batchChainCommitment;   // D9 header field, proof public input
        bytes32 depositChainHead;
        bytes32 withdrawalChainHead;
        bytes32 exitRoot;
        uint256[] domainTotals;         // must be <= held reserves
        uint64  forcedProcessed;
        bytes   proof;
        bytes[] qcSigs;                 // >= 2f+1 replica signatures from NeighborhoodRegistry epoch
        uint64  firstBatchSeq;
        uint64  lastBatchSeq;
        bytes   forcedVerdicts;         // one byte per processed forced entry: 0 applied, 1 invalid
    }

    struct Withdrawal {
        address account;
        address asset;
        uint32  domain;
        uint256 amount;
    }

    event ProofAccepted(uint64 indexed windowId, bytes32 sigmaNext, uint64 firstBatchSeq, uint64 lastBatchSeq);
    event ForcedInclusionQueued(bytes32 indexed digest, uint8 kind, uint64 queuedAt); // kind: 1 withdraw, 2 cancel
    event ForcedBondForfeited(bytes32 indexed digest, address indexed by, uint256 amount);
    event ForfeitedBondsSwept(address indexed feeReserve, uint256 amount);
    event ExitModeActivated(uint64 at, bytes32 frozenSigma);
    event ExitWithdrawal(address indexed account, address indexed asset, uint32 domain, bytes32 nullifier, uint256 amount);
    event DepositReclaimed(uint64 indexed id, address indexed account, uint32 domain, uint256 amount);

    error QuorumNotMet();
    error SigmaMismatch();
    error ReservesExceeded();
    error StaleForcedInclusion(bytes32 digest);
    error ExitModeActive();
    error ExitModeInactive();
    error NullifierUsed(bytes32 nullifier);
    error BadMembershipProof();

    function submitProof(ProofSubmission calldata s, Withdrawal[] calldata withdrawals) external;

    /// @notice Clients may queue only withdrawal or cancellation digests, each with a refundable
    ///         bond (msg.value == forcedBond), up to a per-account cap of pending entries.
    function enqueueForced(bytes32 digest, uint8 kind) external payable;

    /// @notice Anyone may trigger once no proof arrived within T_force or a forced entry aged past T_inc.
    function activateExitMode() external;

    /// @notice Exit Mode withdrawal: membership of (account, asset, domain, available, locked) under
    ///         the exit root frozen with Σ. Resting orders count as cancelled (locked is paid too).
    /// @notice Exit Mode only: return a deposit that no accepted window consumed.
    function reclaimDeposit(bytes32 prevHead, uint64 id, address account, uint32 domain, uint256 amount) external;

    function exitWithdraw(
        address account,
        address asset,
        uint32  domain,
        uint256 available,
        uint256 locked,
        bytes32 nullifier,
        bytes32[] calldata accountProof
    ) external;

    function sigma() external view returns (bytes32);
    function exitRoot() external view returns (bytes32);
    function lastProofAt() external view returns (uint64);
    function tForce() external view returns (uint64);
    function tInc() external view returns (uint64);
    function exitMode() external view returns (bool);
    function exitModeActivatedAt() external view returns (uint64);
    function aMax() external view returns (uint64);
    function oldestForced() external view returns (bytes32 digest, uint64 queuedAt);
    function nullifierUsed(bytes32 nullifier) external view returns (bool);
}
