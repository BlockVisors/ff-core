// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.24;

/// @title ICrucibleRegistry — non-transferable, code-hash-bound admission credentials (Family 6).
/// @notice Deployed on Base (D18). A credential is valid only if t distinct registered attestors
///         signed the IDENTICAL canonical payload digest (each signs only if its own local
///         re-execution produced the same digest bit-for-bit). No transfer function exists.
/// @dev Payload encoding is the canonical big-endian AttestationPayload (Arch plan §7.6).
///      Wall-clock k·F is excluded from the digest. Trade-secret parameters never appear here.
interface ICrucibleRegistry {
    struct Envelope {
        uint64 fuelP99;     // attested p99 fuel per invocation
        uint32 peakPages;   // attested peak Wasm memory pages
    }

    struct Credential {
        bytes32 moduleHash;
        bytes32 costModelId;
        bytes32 hostInterfaceId;
        bytes32 corpusRoot;      // committed hidden-segment Merkle root C_v
        uint32  corpusVersion;
        uint32  integrityQ;      // OIM ×100, fixed-point
        uint32  efficiencyQ;     // LEC ×100, fixed-point
        uint32  eceQ;            // ECE ×1e6, fixed-point
        Envelope envelope;
        uint64  expiry;          // unix seconds (30–180 days after issue)
        bytes32 payloadDigest;   // keccak256 of canonical payload bytes
        bool    revoked;
    }

    event CorpusCommitted(uint32 indexed corpusVersion, bytes32 root, uint64 revealNotBefore);
    event CorpusRevealed(uint32 indexed corpusVersion, bytes32 root);
    event CredentialIssued(bytes32 indexed moduleHash, bytes32 indexed payloadDigest, uint64 expiry);
    event CredentialRevoked(bytes32 indexed moduleHash, bytes32 reason);
    event AttestorSetUpdated(uint64 indexed epoch, uint8 t, uint8 m);

    error UnknownAttestor(address signer);
    error DuplicateAttestor(address signer);
    error BelowThreshold(uint256 got, uint8 t);
    error CorpusNotCommitted(uint32 corpusVersion);
    error RevealTooEarly(uint32 corpusVersion);
    error DigestMismatch();

    /// @notice Commit a hidden corpus segment root BEFORE it is used for any attestation.
    function commitCorpus(uint32 corpusVersion, bytes32 root, uint64 revealNotBefore) external;

    /// @notice Reveal only after every credential that depended on it has expired.
    function revealCorpus(uint32 corpusVersion, bytes32[] calldata segmentLeaves, bytes32[][] calldata proofs) external;

    /// @notice Issue a credential. `payload` is the canonical byte encoding (format 1, 183 bytes,
    ///         frozen 2026-11-30); `sigs` are 65-byte secp256k1 signatures.
    /// @dev SIGNATURE SCHEME LOCKED (decision A9): each attestor signs
    ///      EIP-191 personal_sign(keccak256(payload)), i.e. the registry recovers from
    ///      keccak256("\x19Ethereum Signed Message:\n32" ‖ keccak256(payload)).
    ///      The same preimage is used by crucible-client.ts verifyThreshold(). Any change of
    ///      scheme or curve ships as a new payload format, changed here and in both encoders at once.
    /// @dev Reverts unless >= t distinct current-epoch attestors signed the same digest and
    ///      the payload's corpusVersion is committed.
    function issue(bytes calldata payload, bytes[] calldata sigs) external returns (bytes32 payloadDigest);

    /// @notice Payload format accepted by issue(). Format 1 = the 183-byte layout above.
    function payloadFormat() external pure returns (uint8);

    function revoke(bytes32 moduleHash, bytes32 reason) external;

    /// @notice Runtime admission check used by the FEE credential cache refresher.
    /// @return ok true iff a non-revoked, unexpired credential binds all three ids.
    function isAdmitted(bytes32 moduleHash, bytes32 costModelId, bytes32 hostInterfaceId)
        external view returns (bool ok, Envelope memory envelope, uint64 expiry);

    function credentialOf(bytes32 moduleHash) external view returns (Credential memory);
    function attestorSet() external view returns (uint64 epoch, uint8 t, uint8 m, address[] memory members);
}
