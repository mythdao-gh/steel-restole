// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.9;

import {Steel} from "./Steel.sol";

/// @title ISteelValidator — the external-facing commitment validator seam.
/// @notice `Steel.validateCommitment` is an **internal** library function, so a consumer that
///         wants to validate a Steel commitment without importing the library (an import-free
///         app contract, a separate repo) cannot call it directly. This interface is the seam:
///         deploy [`SteelValidator`] and pass its address.
///
///         The ABI is the flattened commitment `(id, digest, configID)` that a Steel journal's
///         first 96 bytes decode to:
///         `abi.decode(journal[0:96], (uint256, bytes32, bytes32))`.
interface ISteelValidator {
    /// @notice Validate a Steel commitment against the current chain.
    /// @param id       the versioned commitment id (`version << 240 | claimId`)
    /// @param digest   the committed digest (block hash / beacon root / light-client root)
    /// @param configID the configID the commitment was made under
    /// @return True when the commitment commits to a block on the current chain.
    /// @dev Reverts (rather than returning false) for the cases `Steel` treats as invalid:
    ///      a block outside the EIP-2935 history window, a wrong `configID`, an unsupported
    ///      commitment version, or a light-client (v3) commitment (which needs an anchor and must
    ///      use [`LightClientAnchor.validate`] instead).
    function validateCommitment(uint256 id, bytes32 digest, bytes32 configID) external view returns (bool);
}

/// @title SteelValidator — the deployed adapter around the `Steel` library.
/// @notice Implements [`ISteelValidator`] by wrapping the internal `Steel.validateCommitment`.
///         Stateless, no constructor arguments, no owner — the trust root is the chain itself
///         (the block hash / EIP-2935 / EIP-4788 contracts the library reads).
///
///         This is the contract an import-free consumer (e.g. a `BlobGitVerifier` whose
///         `ISteelValidator steel_` constructor parameter points here) uses: it needs no import
///         on `Steel.sol` and no `Steel.Commitment` struct definition.
contract SteelValidator is ISteelValidator {
    /// @inheritdoc ISteelValidator
    function validateCommitment(uint256 id, bytes32 digest, bytes32 configID)
        external
        view
        returns (bool)
    {
        return Steel.validateCommitment(Steel.Commitment(id, digest, configID));
    }
}
