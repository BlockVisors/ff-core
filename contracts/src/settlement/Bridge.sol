// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @title Bridge — escrow holding the reserves that back the neighborhood's domain totals.
/// @notice Deposits extend the deposit hash chain (C7) that the next proof window must consume.
///         Funds leave only through the SettlementVerifier: proven withdrawals or Exit Mode claims.
contract Bridge {
    using SafeERC20 for IERC20;

    error NotGovernance();
    error NotVerifier();
    error VerifierAlreadySet();
    error UnknownDomain(uint32 domain);
    error DomainExists(uint32 domain);
    error ZeroAmount();

    event DomainAdded(uint32 indexed domain, address token, uint256 index);
    event Deposited(uint64 indexed id, address indexed account, address token, uint32 domain, uint256 amount, bytes32 head);
    event Registered(uint64 indexed id, address indexed account, uint32 handle, bytes32 sigR, bytes32 sigS, bytes32 head);
    event PaidOut(address indexed to, uint32 domain, uint256 amount);

    struct Domain {
        address token;
        uint256 reserves;
        bool exists;
    }

    address public immutable governance;
    address public verifier;
    mapping(uint32 => Domain) public domains;
    uint32[] public domainIds; // order = index into domainTotals

    bytes32 public depositHead;
    uint64 public depositCount;
    /// @notice Deposit count at which `head` was the chain head (0 = unknown head).
    mapping(bytes32 => uint64) public depositIndexOf;

    constructor(address governance_) {
        governance = governance_;
    }

    function setVerifier(address v) external {
        if (msg.sender != governance) revert NotGovernance();
        if (verifier != address(0)) revert VerifierAlreadySet();
        verifier = v;
    }

    function addDomain(uint32 domain, address token) external {
        if (msg.sender != governance) revert NotGovernance();
        if (domains[domain].exists) revert DomainExists(domain);
        domains[domain] = Domain({token: token, reserves: 0, exists: true});
        domainIds.push(domain);
        emit DomainAdded(domain, token, domainIds.length - 1);
    }

    function domainCount() external view returns (uint256) {
        return domainIds.length;
    }

    function reservesAt(uint256 index) external view returns (uint256) {
        return domains[domainIds[index]].reserves;
    }

    function tokenOf(uint32 domain) external view returns (address) {
        return domains[domain].token;
    }

    /// @notice Deposit for `msg.sender`'s own neighborhood account.
    function deposit(uint32 domain, uint256 amount) external returns (uint64 id) {
        Domain storage d = domains[domain];
        if (!d.exists) revert UnknownDomain(domain);
        if (amount == 0) revert ZeroAmount();
        IERC20(d.token).safeTransferFrom(msg.sender, address(this), amount);
        d.reserves += amount;
        id = ++depositCount;
        depositHead = keccak256(abi.encodePacked(bytes1(0x10), depositHead, id, msg.sender, d.token, domain, amount));
        depositIndexOf[depositHead] = id;
        emit Deposited(id, msg.sender, d.token, domain, amount, depositHead);
    }

    /// @notice Ask the neighborhood to bind `msg.sender` to account `handle`, so deposits held
    ///         under this address (and later ones) credit that account. (`sigR`, `sigS`) is the
    ///         account's invite-key signature (ed25519) over this sender and handle; the
    ///         neighborhood checks it and ignores a bad one. The entry joins the deposit chain
    ///         (tag 0x13) and takes the next deposit id, so windows consume it in order like a
    ///         deposit. It moves no funds.
    function register(uint32 handle, bytes32 sigR, bytes32 sigS) external returns (uint64 id) {
        id = ++depositCount;
        depositHead = keccak256(abi.encodePacked(bytes1(0x13), depositHead, id, msg.sender, handle, sigR, sigS));
        depositIndexOf[depositHead] = id;
        emit Registered(id, msg.sender, handle, sigR, sigS, depositHead);
    }

    function payout(address to, uint32 domain, uint256 amount) external {
        if (msg.sender != verifier) revert NotVerifier();
        Domain storage d = domains[domain];
        if (!d.exists) revert UnknownDomain(domain);
        d.reserves -= amount; // reverts on underflow
        IERC20(d.token).safeTransfer(to, amount);
        emit PaidOut(to, domain, amount);
    }
}
