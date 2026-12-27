// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {BatchHard} from "./BatchHard.sol";

/// @notice Minimal ERC-1967 proxy, inlined so the factory has no dependency beyond the
///         BatchHard implementation.
contract BatchHardProxy {
    /// @dev ERC-1967 implementation slot: keccak256("eip1967.proxy.implementation") - 1.
    bytes32 private constant _IMPL_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    constructor(address implementation) {
        assembly {
            sstore(_IMPL_SLOT, implementation)
        }
    }

    fallback() external payable {
        assembly {
            let impl := sload(_IMPL_SLOT)
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }

    receive() external payable {}
}

/// @title BatchHardFactory — permissionless BatchHard deploys.
/// @notice Anyone may call `create`. The factory deploys a UUPS proxy over the `BatchHard`
///         implementation and initializes it with an owner:
///
///   - `create(board, verifier, owner)` — an **owned** build: `owner` may upgrade it, register
///     verifiers, or renounce.
///   - `createPermissionless(board, verifier)` — a **permissionless** build: initialized with
///     `owner = address(0)`, so it has no owner from the moment it exists. Nobody (the deployer
///     included) can upgrade it, swap its verifier, or seize its funds.
///
/// The factory is stateless apart from the immutable implementation address, so it holds no
/// privileges over what it creates.
contract BatchHardFactory {
    /// @notice The BatchHard implementation every proxy points at (immutable: the factory can
    ///         never swap it).
    address public immutable implementation;

    /// @notice A new BatchHard was created at `proxy` for `board`, owned by `owner` (zero =
    ///         permissionless).
    event BatchHardCreated(
        address indexed proxy, address indexed board, address indexed owner, address verifier
    );

    error ZeroAddress();

    constructor(address implementation_) {
        if (implementation_ == address(0)) revert ZeroAddress();
        implementation = implementation_;
    }

    /// @notice Deploy an **owned** BatchHard. Permissionless to call: anyone may, and the caller
    ///         names the owner (itself, a multisig, …).
    function create(address board_, address verifier_, address owner_)
        external
        returns (address proxy)
    {
        return _create(board_, verifier_, owner_);
    }

    /// @notice Deploy a **permissionless** BatchHard: initialized with `owner = address(0)`, so it
    ///         can never be upgraded or reconfigured. Permissionless to call.
    function createPermissionless(address board_, address verifier_)
        external
        returns (address proxy)
    {
        return _create(board_, verifier_, address(0));
    }

    function _create(address board_, address verifier_, address owner_)
        internal
        returns (address proxy)
    {
        if (board_ == address(0)) revert ZeroAddress();
        BatchHardProxy p = new BatchHardProxy(implementation);
        proxy = address(p);
        BatchHard(proxy).initialize(board_, verifier_, owner_);
        emit BatchHardCreated(proxy, board_, owner_, verifier_);
    }
}
