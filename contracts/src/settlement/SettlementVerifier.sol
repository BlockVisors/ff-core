// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.28;

import {ISettlementVerifier} from "../interfaces/ISettlementVerifier.sol";
import {IProofVerifier} from "./IProofVerifier.sol";
import {NeighborhoodRegistry} from "./NeighborhoodRegistry.sol";
import {Bridge} from "./Bridge.sol";
import {ExitMerkle} from "./ExitMerkle.sol";

/// @title SettlementVerifier — accepts proof windows, advances Σ, runs forced inclusion and Exit Mode.
/// @notice Not upgradeable in this version: nothing can disable Exit Mode once it is active.
///         Safety properties only; the proof system is behind IProofVerifier (A9).
contract SettlementVerifier is ISettlementVerifier {
    error WrongWindow(uint64 expected, uint64 got);
    error BatchGap(uint64 expected, uint64 got);
    error UnknownDepositHead();
    error DepositHeadRegressed();
    error WithdrawalChainMismatch();
    error TotalsLength();
    error ForcedOverrun();
    error BadForcedKind(uint8 kind);
    error ForcedVerdictsLength();
    error BadForcedVerdict(uint256 index);
    error ProofRejected();
    error AssetMismatch();
    error BadNullifier();
    error ExitConditionsNotMet();
    error BadSignature(uint256 index);
    error WrongBond(uint256 expected);
    error TooManyPending(address account);
    error NothingToRefund();
    error RefundFailed();
    error DepositConsumed(uint64 id);
    error DepositAlreadyReclaimed(uint64 id);
    error DepositNotFound();
    error NothingToSweep();
    error SweepFailed();

    uint256 internal constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    NeighborhoodRegistry public immutable registry;
    Bridge public immutable bridge;
    IProofVerifier public immutable proofVerifier;
    uint64 public immutable tForce;
    uint64 public immutable tInc;
    uint64 public immutable aMax;
    /// @notice Refundable anti-spam bond per forced entry. Returned once a proof covers the entry
    ///         with verdict APPLIED (or after Exit Mode activates: the operator, not the user,
    ///         failed); forfeited when the covering window marks the entry INVALID. Makes flooding
    ///         the queue to force Exit Mode costly.
    uint256 public immutable forcedBond;
    /// @notice Maximum active (enqueued, not yet covered) forced entries per address.
    uint32 public constant MAX_ACTIVE_FORCED = 2;
    /// @notice Per-entry verdicts a window reports for the forced prefix it covers.
    uint8 public constant FORCED_APPLIED = 0;
    uint8 public constant FORCED_INVALID = 1;

    bytes32 public sigma;
    bytes32 public exitRoot;
    uint64 public lastWindowId;
    uint64 public lastBatchSeq;
    uint64 public lastProofAt;
    uint64 public depositsConsumed;
    /// Exit Mode: deposits the neighborhood never consumed, returned to their depositor.
    mapping(uint64 => bool) public depositReclaimed;
    bytes32 public depositHeadConsumed;
    bytes32 public withdrawalHead;

    bool public exitMode;
    uint64 public exitModeActivatedAt;
    uint64 public exitEpoch;
    mapping(bytes32 => bool) public nullifierUsed;

    bytes32[] internal _forced;
    uint64[] internal _forcedAt;
    address[] internal _forcedBy;
    uint256 public forcedFront;
    mapping(address => uint32) public pendingOf;
    mapping(address => uint256) public refundable;
    /// @notice Bonds retained for entries a window marked INVALID, not yet swept.
    uint256 public forfeitedBonds;
    /// @notice Protocol fee reserve: the only recipient of forfeited bonds (dg, 2026-12-02).
    address public immutable feeReserve;

    constructor(
        NeighborhoodRegistry registry_,
        Bridge bridge_,
        IProofVerifier proofVerifier_,
        bytes32 sigma0,
        bytes32 exitRoot0,
        uint64 tForce_,
        uint64 tInc_,
        uint64 aMax_,
        uint256 forcedBond_,
        address feeReserve_
    ) {
        registry = registry_;
        bridge = bridge_;
        proofVerifier = proofVerifier_;
        sigma = sigma0;
        exitRoot = exitRoot0;
        tForce = tForce_;
        tInc = tInc_;
        aMax = aMax_;
        forcedBond = forcedBond_;
        feeReserve = feeReserve_;
        lastProofAt = uint64(block.timestamp);
    }

    // ------------------------------------------------------------------ public-input hash

    struct PI {
        uint256 chainId;
        address verifier;
        uint64 windowId;
        uint64 firstBatchSeq;
        uint64 lastBatchSeq;
        bytes32 sigmaPrev;
        bytes32 sigmaNext;
        bytes32 batchChainCommitment;
        bytes32 depositChainHead;
        bytes32 withdrawalChainHead;
        bytes32 exitRoot;
        bytes32 totalsHash;
        bytes32 forcedCovered;
        uint64 forcedProcessed;
    }

    /// @notice Pure mirror of ff-settle `PublicInputs::hash` (exposed for parity tests).
    function computePiHash(PI memory p) public pure returns (bytes32) {
        bytes memory a = abi.encodePacked(
            "ff-window-pi/v1", p.chainId, p.verifier, p.windowId, p.firstBatchSeq, p.lastBatchSeq, p.sigmaPrev, p.sigmaNext
        );
        bytes memory b = abi.encodePacked(
            p.batchChainCommitment,
            p.depositChainHead,
            p.withdrawalChainHead,
            p.exitRoot,
            p.totalsHash,
            p.forcedCovered,
            p.forcedProcessed
        );
        return keccak256(abi.encodePacked(a, b));
    }

    function totalsHash(uint256[] calldata t) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(t));
    }

    // ------------------------------------------------------------------ forced inclusion

    function enqueueForced(bytes32 digest, uint8 kind) external payable {
        if (exitMode) revert ExitModeActive();
        if (kind != 1 && kind != 2) revert BadForcedKind(kind);
        if (msg.value != forcedBond) revert WrongBond(forcedBond);
        if (pendingOf[msg.sender] >= MAX_ACTIVE_FORCED) revert TooManyPending(msg.sender);
        pendingOf[msg.sender] += 1;
        _forced.push(digest);
        _forcedAt.push(uint64(block.timestamp));
        _forcedBy.push(msg.sender);
        emit ForcedInclusionQueued(digest, kind, uint64(block.timestamp));
    }

    function oldestForced() public view returns (bytes32 digest, uint64 queuedAt) {
        if (forcedFront >= _forced.length) return (bytes32(0), 0);
        return (_forced[forcedFront], _forcedAt[forcedFront]);
    }

    function forcedLength() external view returns (uint256) {
        return _forced.length;
    }

    // ------------------------------------------------------------------ proof windows

    function submitProof(ProofSubmission calldata s, Withdrawal[] calldata withdrawals) external {
        if (exitMode) revert ExitModeActive();
        if (s.windowId != lastWindowId + 1) revert WrongWindow(lastWindowId + 1, s.windowId);
        if (s.sigmaPrev != sigma) revert SigmaMismatch();
        if (s.firstBatchSeq != lastBatchSeq + 1 || s.lastBatchSeq < s.firstBatchSeq) {
            revert BatchGap(lastBatchSeq + 1, s.firstBatchSeq);
        }

        // Deposits: the window consumed a prefix of the on-chain deposit chain, never less than before.
        uint64 depIdx = 0;
        if (s.depositChainHead != bytes32(0)) {
            depIdx = bridge.depositIndexOf(s.depositChainHead);
            if (depIdx == 0) revert UnknownDepositHead();
        }
        if (depIdx < depositsConsumed) revert DepositHeadRegressed();

        // Withdrawals: recompute the chain over the paid list.
        bytes32 wh = withdrawalHead;
        for (uint256 i = 0; i < withdrawals.length; i++) {
            Withdrawal calldata w = withdrawals[i];
            if (bridge.tokenOf(w.domain) != w.asset) revert AssetMismatch();
            wh = keccak256(abi.encodePacked(bytes1(0x11), wh, w.account, w.asset, w.domain, w.amount));
        }
        if (wh != s.withdrawalChainHead) revert WithdrawalChainMismatch();

        // Forced inclusion: FIFO prefix covered by this window, each with the verdict the proof
        // attests (bound into the chain); nothing left older than T_inc.
        bytes32 covered;
        {
            uint256 front = forcedFront;
            if (front + s.forcedProcessed > _forced.length) revert ForcedOverrun();
            if (s.forcedVerdicts.length != s.forcedProcessed) revert ForcedVerdictsLength();
            for (uint256 i = 0; i < s.forcedProcessed; i++) {
                uint8 vd = uint8(s.forcedVerdicts[i]);
                if (vd > FORCED_INVALID) revert BadForcedVerdict(i);
                covered = keccak256(abi.encodePacked(bytes1(0x12), covered, _forced[front + i], vd));
            }
            front += s.forcedProcessed;
            if (front < _forced.length && _forcedAt[front] + tInc < block.timestamp) {
                revert StaleForcedInclusion(_forced[front]);
            }
        }

        // Reserves: post-window totals plus this window's payouts must be covered.
        uint256 nd = bridge.domainCount();
        if (s.domainTotals.length != nd) revert TotalsLength();
        for (uint256 i = 0; i < nd; i++) {
            uint256 out = 0;
            uint32 dom = bridge.domainIds(i);
            for (uint256 j = 0; j < withdrawals.length; j++) {
                if (withdrawals[j].domain == dom) out += withdrawals[j].amount;
            }
            if (s.domainTotals[i] + out > bridge.reservesAt(i)) revert ReservesExceeded();
        }

        bytes32 pi = computePiHash(
            PI({
                chainId: block.chainid,
                verifier: address(this),
                windowId: s.windowId,
                firstBatchSeq: s.firstBatchSeq,
                lastBatchSeq: s.lastBatchSeq,
                sigmaPrev: s.sigmaPrev,
                sigmaNext: s.sigmaNext,
                batchChainCommitment: s.batchChainCommitment,
                depositChainHead: s.depositChainHead,
                withdrawalChainHead: s.withdrawalChainHead,
                exitRoot: s.exitRoot,
                totalsHash: totalsHash(s.domainTotals),
                forcedCovered: covered,
                forcedProcessed: s.forcedProcessed
            })
        );
        _checkQuorum(pi, s.qcSigs);
        if (!proofVerifier.verify(s.proof, pi)) revert ProofRejected();

        // Effects.
        sigma = s.sigmaNext;
        exitRoot = s.exitRoot;
        lastWindowId = s.windowId;
        lastBatchSeq = s.lastBatchSeq;
        lastProofAt = uint64(block.timestamp);
        depositsConsumed = depIdx;
        depositHeadConsumed = s.depositChainHead;
        withdrawalHead = wh;
        {
            uint256 front = forcedFront;
            for (uint256 i = 0; i < s.forcedProcessed; i++) {
                address by = _forcedBy[front + i];
                pendingOf[by] -= 1;
                if (uint8(s.forcedVerdicts[i]) == FORCED_APPLIED) {
                    refundable[by] += forcedBond;
                } else {
                    forfeitedBonds += forcedBond;
                    emit ForcedBondForfeited(_forced[front + i], by, forcedBond);
                }
            }
            forcedFront = front + s.forcedProcessed;
        }
        emit ProofAccepted(s.windowId, s.sigmaNext, s.firstBatchSeq, s.lastBatchSeq);

        // Interactions.
        for (uint256 i = 0; i < withdrawals.length; i++) {
            bridge.payout(withdrawals[i].account, withdrawals[i].domain, withdrawals[i].amount);
        }
    }

    /// @notice QC check exposed for parity tests: >= 2f+1 distinct current-epoch replicas.
    function checkQuorum(bytes32 pi, bytes[] calldata sigs) external view returns (uint256) {
        return _checkQuorum(pi, sigs);
    }

    function _checkQuorum(bytes32 pi, bytes[] calldata sigs) internal view returns (uint256 n) {
        bytes32 h = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", pi));
        uint64 e = registry.currentEpoch();
        address[] memory seen = new address[](sigs.length);
        for (uint256 i = 0; i < sigs.length; i++) {
            bytes calldata sig = sigs[i];
            if (sig.length != 65) revert BadSignature(i);
            bytes32 r = bytes32(sig[0:32]);
            bytes32 sv = bytes32(sig[32:64]);
            uint8 v = uint8(sig[64]);
            if (uint256(sv) > HALF_N || (v != 27 && v != 28)) revert BadSignature(i);
            address a = ecrecover(h, v, r, sv);
            if (a == address(0) || !registry.isMember(e, a)) revert QuorumNotMet();
            for (uint256 j = 0; j < n; j++) {
                if (seen[j] == a) revert QuorumNotMet();
            }
            seen[n++] = a;
        }
        if (n < registry.quorum(e)) revert QuorumNotMet();
    }

    /// @notice Pull-based bond refund (covered entries; after Exit Mode, every pending entry).
    function claimRefund() external {
        uint256 amt = refundable[msg.sender];
        if (exitMode && pendingOf[msg.sender] > 0) {
            amt += uint256(pendingOf[msg.sender]) * forcedBond;
            pendingOf[msg.sender] = 0;
        }
        if (amt == 0) revert NothingToRefund();
        refundable[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amt}("");
        if (!ok) revert RefundFailed();
    }

    /// @notice Send forfeited bonds to the protocol fee reserve. Anyone may call; the recipient is
    ///         fixed at deployment. Refundable bonds are never touched.
    function sweepForfeited() external {
        uint256 amt = forfeitedBonds;
        if (amt == 0) revert NothingToSweep();
        forfeitedBonds = 0;
        emit ForfeitedBondsSwept(feeReserve, amt);
        (bool ok,) = feeReserve.call{value: amt}("");
        if (!ok) revert SweepFailed();
    }

    // ------------------------------------------------------------------ Exit Mode

    function activateExitMode() external {
        if (exitMode) revert ExitModeActive();
        bool noProof = block.timestamp > uint256(lastProofAt) + tForce;
        (bytes32 d, uint64 at) = oldestForced();
        bool stale = d != bytes32(0) && block.timestamp > uint256(at) + tInc;
        if (!noProof && !stale) revert ExitConditionsNotMet();
        exitMode = true;
        exitModeActivatedAt = uint64(block.timestamp);
        exitEpoch = lastWindowId;
        emit ExitModeActivated(uint64(block.timestamp), sigma);
    }

    function exitNullifier(address account, address asset, uint32 domain, uint64 epoch) public pure returns (bytes32) {
        return keccak256(abi.encodePacked("ff-exit-nullifier/v1", account, asset, domain, epoch));
    }

    function exitWithdraw(
        address account,
        address asset,
        uint32 domain,
        uint256 available,
        uint256 locked,
        bytes32 nullifier,
        bytes32[] calldata accountProof
    ) external {
        if (!exitMode) revert ExitModeInactive();
        if (bridge.tokenOf(domain) != asset) revert AssetMismatch();
        if (nullifier != exitNullifier(account, asset, domain, exitEpoch)) revert BadNullifier();
        if (nullifierUsed[nullifier]) revert NullifierUsed(nullifier);
        bytes32 leaf = ExitMerkle.leaf(account, asset, domain, available, locked);
        if (!ExitMerkle.verify(exitRoot, leaf, accountProof)) revert BadMembershipProof();
        nullifierUsed[nullifier] = true;
        uint256 amount = available + locked;
        emit ExitWithdrawal(account, asset, domain, nullifier, amount);
        bridge.payout(account, domain, amount);
    }

    /// @notice Exit Mode: return a deposit no accepted window consumed (id > depositsConsumed).
    /// Those funds are in the Bridge's reserves but in no exit leaf, so without this they would
    /// be stranded. The caller gives the deposit's fields and the deposit-chain head before it;
    /// the Bridge's head-to-index map proves both, so only the real deposit matches. Funds always
    /// go to the depositing account, whoever submits.
    function reclaimDeposit(bytes32 prevHead, uint64 id, address account, uint32 domain, uint256 amount) external {
        if (!exitMode) revert ExitModeInactive();
        if (id <= depositsConsumed) revert DepositConsumed(id);
        if (depositReclaimed[id]) revert DepositAlreadyReclaimed(id);
        if (id == 1 ? prevHead != bytes32(0) : bridge.depositIndexOf(prevHead) != id - 1) revert DepositNotFound();
        address token = bridge.tokenOf(domain);
        bytes32 head = keccak256(abi.encodePacked(bytes1(0x10), prevHead, id, account, token, domain, amount));
        if (token == address(0) || bridge.depositIndexOf(head) != id) revert DepositNotFound();
        depositReclaimed[id] = true;
        emit DepositReclaimed(id, account, domain, amount);
        bridge.payout(account, domain, amount);
    }

    /// @notice Exit-tree membership under the current root (used by the Vault to sync its NAV).
    function verifyExitLeaf(address account, address asset, uint32 domain, uint256 available, uint256 locked, bytes32[] calldata proof)
        external
        view
        returns (bool)
    {
        return ExitMerkle.verify(exitRoot, ExitMerkle.leaf(account, asset, domain, available, locked), proof);
    }

    function exitLeaf(address account, address asset, uint32 domain, uint256 available, uint256 locked)
        external
        pure
        returns (bytes32)
    {
        return ExitMerkle.leaf(account, asset, domain, available, locked);
    }
}
