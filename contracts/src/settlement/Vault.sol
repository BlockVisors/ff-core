// SPDX-License-Identifier: BUSL-1.1
pragma solidity 0.8.28;

import {ERC4626} from "@openzeppelin/contracts/token/ERC20/extensions/ERC4626.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Bridge} from "./Bridge.sol";
import {SettlementVerifier} from "./SettlementVerifier.sol";

/// @title Vault — ERC-4626 shares for LP liquidity traded inside the neighborhood.
/// @notice Deposits go straight to the Bridge under the vault's own account, so they enter the
///         neighborhood only through the settlement bridge. The share price comes from
///         GLOBALLY_FINAL state: anyone may sync the vault's balance by proving its exit-tree
///         leaf under the verifier's current exit root. Until the next proof covers a deposit,
///         it counts at face value as in-flight.
///         Redemptions pay from idle assets only (assets returned to the vault by proven
///         withdrawals). Requesting such a withdrawal is an operator action inside the
///         neighborhood and is out of scope here.
contract Vault is ERC4626 {
    using SafeERC20 for IERC20;

    error StaleSync(uint64 window);
    error BadProof();

    event NavSynced(uint64 indexed window, uint256 provenBalance, uint256 inFlight);

    Bridge public immutable bridge;
    SettlementVerifier public immutable verifier;
    uint32 public immutable domain;

    uint256 public provenBalance;
    uint64 public syncedWindow;

    struct InFlight {
        uint64 depositId;
        uint256 amount;
    }

    InFlight[] internal _inFlight;
    uint256 internal _inFlightFront;
    uint256 public inFlightTotal;

    constructor(IERC20 asset_, Bridge bridge_, SettlementVerifier verifier_, uint32 domain_)
        ERC20("FF Vault Share", "ffVS")
        ERC4626(asset_)
    {
        bridge = bridge_;
        verifier = verifier_;
        domain = domain_;
    }

    function totalAssets() public view override returns (uint256) {
        return provenBalance + inFlightTotal + IERC20(asset()).balanceOf(address(this));
    }

    function maxWithdraw(address owner) public view override returns (uint256) {
        uint256 idle = IERC20(asset()).balanceOf(address(this));
        uint256 m = super.maxWithdraw(owner);
        return m < idle ? m : idle;
    }

    function maxRedeem(address owner) public view override returns (uint256) {
        uint256 s = super.maxRedeem(owner);
        uint256 byIdle = convertToShares(IERC20(asset()).balanceOf(address(this)));
        return s < byIdle ? s : byIdle;
    }

    function _deposit(address caller, address receiver, uint256 assets, uint256 shares) internal override {
        super._deposit(caller, receiver, assets, shares);
        IERC20(asset()).forceApprove(address(bridge), assets);
        uint64 id = bridge.deposit(domain, assets);
        _inFlight.push(InFlight({depositId: id, amount: assets}));
        inFlightTotal += assets;
    }

    /// @notice Proves the vault's (available, locked) leaf under the latest exit root.
    function syncNav(uint256 available, uint256 locked, bytes32[] calldata proof) external {
        uint64 w = verifier.lastWindowId();
        if (w <= syncedWindow) revert StaleSync(w);
        if (!verifier.verifyExitLeaf(address(this), asset(), domain, available, locked, proof)) revert BadProof();
        uint64 consumed = verifier.depositsConsumed();
        uint256 front = _inFlightFront;
        while (front < _inFlight.length && _inFlight[front].depositId <= consumed) {
            inFlightTotal -= _inFlight[front].amount;
            front++;
        }
        _inFlightFront = front;
        provenBalance = available + locked;
        syncedWindow = w;
        emit NavSynced(w, provenBalance, inFlightTotal);
    }
}
