// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {GovernedProxy} from "governance/GovernedProxy.sol";

/// @title BatchHardFactory — permissionless BatchHard deploys (G-8).
/// @notice Anyone may call `create`. Each BatchHard is a `GovernedProxy` over the shared
///         `MultiBeacon` id `steel.BatchHard` (= id 0, so the IBeacon-compat `implementation()`
///         answers it); the proxy's `initData` atomically initializes the core with the Board, a
///         first verifier, and the bootstrap config owner.
///
///         The factory is stateless — it holds no privileges over what it creates, and it is not
///         itself governed or proxied. The beacon must have `steel.BatchHard` registered before a
///         proxy for that id can be deployed (the `GovernedProxy` ctor reverts UnknownId).
///
/// ## Who governs a BatchHard
///
///   - **upgrades** — the beacon's governance structure for id 0 (`FutarchyStructure` /
///     `CommitteeStructure`); never this factory, never an in-core key;
///   - **config** (`setVerifier`) — the core's `authority` seam: the bootstrap owner named here
///     hands it to a governance object with `setAuthority(governanceObject)`.
contract BatchHardFactory {
    bytes32 public constant BATCH_HARD_ID = keccak256("steel.BatchHard");

    /// @notice The shared MultiBeacon every proxy reads its core from.
    address public immutable beacon;

    /// @notice A new BatchHard proxy was created at `proxy` for `board`, with bootstrap owner
    ///         `owner` (zero = no bootstrap owner) and first verifier `verifier`.
    event BatchHardCreated(address indexed proxy, address indexed board, address indexed owner, address verifier);

    error ZeroAddress();

    constructor(address beacon_) {
        if (beacon_ == address(0)) revert ZeroAddress();
        beacon = beacon_;
    }

    /// @notice Deploy a BatchHard proxy and initialize it atomically. Permissionless to call:
    ///         anyone may, and the caller names the bootstrap config owner (which hands the
    ///         verifier-config gate to a governance authority; it never owns upgrades).
    function create(address board_, address verifier_, address owner_) external returns (address proxy) {
        if (board_ == address(0)) revert ZeroAddress();
        proxy = address(
            new GovernedProxy(
                beacon, BATCH_HARD_ID, abi.encodeCall(IInitialize.initialize, (board_, verifier_, owner_))
            )
        );
        emit BatchHardCreated(proxy, board_, owner_, verifier_);
    }
}

interface IInitialize {
    function initialize(address board_, address verifier_, address owner_) external;
}
