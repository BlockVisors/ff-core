// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.28;

import {ICrucibleRegistry} from "./interfaces/ICrucibleRegistry.sol";

/// @title CrucibleRegistry — non-transferable, code-hash-bound admission credentials (Family 6).
/// @notice Testnet implementation of ICrucibleRegistry (Phase 3). There is no transfer function.
///         A credential exists only if >= t distinct current-epoch attestors signed the identical
///         canonical payload (format 1, 183 bytes, big-endian) under EIP-191 over keccak256.
/// @dev Governance is one address (a timelock in front of the ops multisig). Payload offsets
///      follow ff-crucible-harness/src/payload.rs, which is normative.
contract CrucibleRegistry is ICrucibleRegistry {
    uint8 internal constant FORMAT = 1;
    uint256 internal constant PAYLOAD_LEN = 183;
    uint64 public constant MIN_LIFETIME = 30 days;
    uint64 public constant MAX_LIFETIME = 180 days;
    /// secp256k1n / 2: signatures with a higher s are malleable copies and are rejected.
    uint256 internal constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    error NotGovernance();
    error BadPayloadLength(uint256 len);
    error CorpusRootMismatch();
    error CorpusAlreadyCommitted(uint32 corpusVersion);
    error CriticalFailure();
    error UnsupportedExecutionTier(uint16 flags);
    error BadExpiry(uint64 expiry);
    error SubmissionInFuture(uint64 submissionTime);
    error AlreadyIssued(bytes32 payloadDigest);
    error BadSignature(uint256 index);
    error InvalidAttestorSet();
    error RevealProofInvalid(uint256 index);
    error NoCredential(bytes32 moduleHash);

    event SegmentRevealed(uint32 indexed corpusVersion, bytes32 leaf);
    event GovernanceTransferred(address indexed to);

    struct Corpus {
        bytes32 root;
        uint64 revealNotBefore;
        uint64 lastExpiry; // latest expiry of any credential attested under this version
        bool committed;
    }

    address public governance;
    uint64 internal _epoch;
    uint8 internal _t;
    address[] internal _members;
    mapping(address => uint64) internal _memberEpoch; // == _epoch iff currently registered

    mapping(uint32 => Corpus) public corpora;
    mapping(bytes32 => Credential) internal _creds;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert NotGovernance();
        _;
    }

    constructor(address governance_, address[] memory members, uint8 t) {
        governance = governance_;
        _setAttestors(members, t);
    }

    // ---------------------------------------------------------------- governance

    function transferGovernance(address to) external onlyGovernance {
        governance = to;
        emit GovernanceTransferred(to);
    }

    /// @notice Replace the attestor set. Starts a new epoch; signatures from the old set stop
    ///         counting immediately. Existing credentials are unaffected (no retroactive change).
    function setAttestorSet(address[] calldata members, uint8 t) external onlyGovernance {
        _setAttestors(members, t);
    }

    function _setAttestors(address[] memory members, uint8 t) internal {
        uint256 m = members.length;
        if (t == 0 || m == 0 || m > 255 || t > m) revert InvalidAttestorSet();
        uint64 e = _epoch + 1;
        for (uint256 i = 0; i < m; i++) {
            address a = members[i];
            if (a == address(0) || _memberEpoch[a] == e) revert InvalidAttestorSet();
            _memberEpoch[a] = e;
        }
        _epoch = e;
        _t = t;
        _members = members;
        emit AttestorSetUpdated(e, t, uint8(m));
    }

    function commitCorpus(uint32 corpusVersion, bytes32 root, uint64 revealNotBefore)
        external
        onlyGovernance
    {
        Corpus storage c = corpora[corpusVersion];
        if (c.committed) revert CorpusAlreadyCommitted(corpusVersion);
        c.root = root;
        c.revealNotBefore = revealNotBefore;
        c.committed = true;
        emit CorpusCommitted(corpusVersion, root, revealNotBefore);
    }

    function revoke(bytes32 moduleHash, bytes32 reason) external onlyGovernance {
        Credential storage c = _creds[moduleHash];
        if (c.moduleHash == bytes32(0)) revert NoCredential(moduleHash);
        c.revoked = true;
        emit CredentialRevoked(moduleHash, reason);
    }

    // ---------------------------------------------------------------- commit-reveal

    /// @notice Reveal retired segment leaves with membership proofs against C_v. Allowed only
    ///         after revealNotBefore AND after the last credential attested under C_v expired.
    /// @dev Segment tree nodes are sha256(0x03 ‖ min(a,b) ‖ max(a,b)) (position-free), matching
    ///      ff-crucible-harness corpus::sorted_pair. Anyone may call; nothing secret is passed.
    function revealCorpus(uint32 corpusVersion, bytes32[] calldata segmentLeaves, bytes32[][] calldata proofs)
        external
    {
        Corpus storage c = corpora[corpusVersion];
        if (!c.committed) revert CorpusNotCommitted(corpusVersion);
        uint64 floor = c.revealNotBefore > c.lastExpiry ? c.revealNotBefore : c.lastExpiry;
        if (block.timestamp < floor) revert RevealTooEarly(corpusVersion);
        if (segmentLeaves.length != proofs.length) revert RevealProofInvalid(segmentLeaves.length);
        for (uint256 i = 0; i < segmentLeaves.length; i++) {
            bytes32 acc = segmentLeaves[i];
            bytes32[] calldata p = proofs[i];
            for (uint256 j = 0; j < p.length; j++) {
                acc = _sortedPair(acc, p[j]);
            }
            if (acc != c.root) revert RevealProofInvalid(i);
            emit SegmentRevealed(corpusVersion, segmentLeaves[i]);
        }
        emit CorpusRevealed(corpusVersion, c.root);
    }

    function _sortedPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a <= b ? sha256(abi.encodePacked(bytes1(0x03), a, b)) : sha256(abi.encodePacked(bytes1(0x03), b, a));
    }

    // ---------------------------------------------------------------- issuance

    function payloadFormat() external pure returns (uint8) {
        return FORMAT;
    }

    function issue(bytes calldata payload, bytes[] calldata sigs) external returns (bytes32 payloadDigest) {
        if (payload.length != PAYLOAD_LEN) revert BadPayloadLength(payload.length);
        payloadDigest = keccak256(payload);

        Credential memory c;
        c.moduleHash = bytes32(payload[0:32]);
        c.costModelId = bytes32(payload[32:64]);
        c.hostInterfaceId = bytes32(payload[64:96]);
        c.corpusVersion = uint32(bytes4(payload[96:100]));
        c.corpusRoot = bytes32(payload[100:132]);
        c.integrityQ = uint32(bytes4(payload[132:136]));
        c.efficiencyQ = uint32(bytes4(payload[136:140]));
        c.eceQ = uint32(bytes4(payload[140:144]));
        // n_pass [144:148], n_total [148:152] are informational and stay in the payload only.
        if (payload[152] != 0) revert CriticalFailure();
        c.envelope = Envelope({
            fuelP99: uint64(bytes8(payload[153:161])),
            peakPages: uint32(bytes4(payload[161:165]))
        });
        uint16 flags = uint16(bytes2(payload[165:167]));
        if ((flags >> 1) != 0) revert UnsupportedExecutionTier(flags); // WebAssembly tier only (D12)
        c.expiry = uint64(bytes8(payload[167:175]));
        uint64 submitted = uint64(bytes8(payload[175:183]));
        c.payloadDigest = payloadDigest;

        Corpus storage corpus = corpora[c.corpusVersion];
        if (!corpus.committed) revert CorpusNotCommitted(c.corpusVersion);
        if (corpus.root != c.corpusRoot) revert CorpusRootMismatch();
        if (submitted > block.timestamp) revert SubmissionInFuture(submitted);
        if (c.expiry < block.timestamp + MIN_LIFETIME || c.expiry > block.timestamp + MAX_LIFETIME) {
            revert BadExpiry(c.expiry);
        }
        if (_creds[c.moduleHash].payloadDigest == payloadDigest) revert AlreadyIssued(payloadDigest);

        _checkThreshold(payloadDigest, sigs);

        _creds[c.moduleHash] = c;
        if (c.expiry > corpus.lastExpiry) corpus.lastExpiry = c.expiry;
        emit CredentialIssued(c.moduleHash, payloadDigest, c.expiry);
    }

    function _checkThreshold(bytes32 payloadDigest, bytes[] calldata sigs) internal view {
        bytes32 h = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", payloadDigest));
        uint64 e = _epoch;
        address[] memory seen = new address[](sigs.length);
        for (uint256 i = 0; i < sigs.length; i++) {
            address a = _recover(h, sigs[i], i);
            if (_memberEpoch[a] != e) revert UnknownAttestor(a);
            for (uint256 j = 0; j < i; j++) {
                if (seen[j] == a) revert DuplicateAttestor(a);
            }
            seen[i] = a;
        }
        if (sigs.length < _t) revert BelowThreshold(sigs.length, _t);
    }

    function _recover(bytes32 h, bytes calldata sig, uint256 index) internal pure returns (address a) {
        if (sig.length != 65) revert BadSignature(index);
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if (uint256(s) > HALF_N || (v != 27 && v != 28)) revert BadSignature(index);
        a = ecrecover(h, v, r, s);
        if (a == address(0)) revert BadSignature(index);
    }

    // ---------------------------------------------------------------- reads

    function isAdmitted(bytes32 moduleHash, bytes32 costModelId, bytes32 hostInterfaceId)
        external
        view
        returns (bool ok, Envelope memory envelope, uint64 expiry)
    {
        Credential storage c = _creds[moduleHash];
        ok = c.moduleHash != bytes32(0) && !c.revoked && c.expiry > block.timestamp
            && c.costModelId == costModelId && c.hostInterfaceId == hostInterfaceId;
        envelope = c.envelope;
        expiry = c.expiry;
    }

    function credentialOf(bytes32 moduleHash) external view returns (Credential memory) {
        return _creds[moduleHash];
    }

    function attestorSet() external view returns (uint64 epoch, uint8 t, uint8 m, address[] memory members) {
        return (_epoch, _t, uint8(_members.length), _members);
    }
}
