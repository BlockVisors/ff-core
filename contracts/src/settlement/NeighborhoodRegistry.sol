// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.28;

/// @title NeighborhoodRegistry — replica keys per epoch and quorum rules (Family 2 / 4, D22).
/// @notice Key rotation goes through a timelock: governance proposes the next epoch, and it can be
///         activated only after `delay`. Epochs are strictly consecutive and never edited after
///         activation (no retroactive key changes). n = 3f+1; quorum = 2f+1.
contract NeighborhoodRegistry {
    error NotGovernance();
    error BadSet();
    error NoPending();
    error TooEarly(uint64 executableAt);

    event EpochProposed(uint64 indexed epoch, uint64 executableAt);
    event EpochActivated(uint64 indexed epoch, uint8 f, uint256 n);

    struct Pending {
        address[] members;
        uint8 f;
        uint64 executableAt;
        bool exists;
    }

    address public immutable governance;
    uint64 public immutable delay;
    uint64 public currentEpoch;
    mapping(uint64 => address[]) internal _members;
    mapping(uint64 => uint8) public faultsOf;
    mapping(uint64 => mapping(address => bool)) public isMember;
    Pending internal _pending;

    constructor(address governance_, uint64 delay_, address[] memory members, uint8 f) {
        governance = governance_;
        delay = delay_;
        _activate(1, members, f);
    }

    function _check(address[] memory members, uint8 f) internal pure {
        if (f == 0 || members.length != 3 * uint256(f) + 1) revert BadSet();
        for (uint256 i = 0; i < members.length; i++) {
            if (members[i] == address(0)) revert BadSet();
            for (uint256 j = 0; j < i; j++) {
                if (members[j] == members[i]) revert BadSet();
            }
        }
    }

    function _activate(uint64 e, address[] memory members, uint8 f) internal {
        _check(members, f);
        currentEpoch = e;
        faultsOf[e] = f;
        _members[e] = members;
        for (uint256 i = 0; i < members.length; i++) {
            isMember[e][members[i]] = true;
        }
        emit EpochActivated(e, f, members.length);
    }

    function proposeEpoch(address[] calldata members, uint8 f) external {
        if (msg.sender != governance) revert NotGovernance();
        _check(members, f);
        uint64 at = uint64(block.timestamp) + delay;
        _pending = Pending({members: members, f: f, executableAt: at, exists: true});
        emit EpochProposed(currentEpoch + 1, at);
    }

    /// @notice Anyone may activate a proposed epoch once its timelock has passed.
    function activatePending() external {
        Pending memory p = _pending;
        if (!p.exists) revert NoPending();
        if (block.timestamp < p.executableAt) revert TooEarly(p.executableAt);
        delete _pending;
        _activate(currentEpoch + 1, p.members, p.f);
    }

    function membersOf(uint64 e) external view returns (address[] memory) {
        return _members[e];
    }

    function quorum(uint64 e) public view returns (uint256) {
        return 2 * uint256(faultsOf[e]) + 1;
    }
}
