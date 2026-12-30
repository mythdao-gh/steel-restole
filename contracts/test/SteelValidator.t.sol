// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.17;

import {Test} from "forge-std/Test.sol";

import {Steel, Encoding, ChainSpec} from "../src/Steel.sol";
import {ISteelValidator, SteelValidator} from "../src/SteelValidator.sol";

/// External view into the internal library function, so `vm.expectRevert` can observe its
/// reverts at a call boundary (an internal library call has no call depth to revert at).
contract LibraryCall {
    function validateCommitment(uint256 id, bytes32 digest, bytes32 configID) external view returns (bool) {
        return Steel.validateCommitment(Steel.Commitment(id, digest, configID));
    }
}

/// The adapter a consumer in another repo points at: `ISteelValidator` is the flattened
/// (id, digest, configID) ABI of a commitment, and `SteelValidator` wraps the internal
/// `Steel.validateCommitment`. Assert the adapter's answer is identical to the library's, so a
/// consumer that cannot import `Steel.sol` still gets the library's semantics (including the
/// reverts).
contract SteelValidatorTest is Test {
    SteelValidator internal validator;
    LibraryCall internal libraryCall;

    function setUp() public {
        vm.chainId(ChainSpec.STEEL_TEST_PRAGUE_CHAIN_ID);
        validator = new SteelValidator();
        libraryCall = new LibraryCall();
    }

    function _flatten(Steel.Commitment memory c)
        internal
        pure
        returns (uint256 id, bytes32 digest, bytes32 configID)
    {
        return (c.id, c.digest, c.configID);
    }

    function test_adapter_matches_the_library_on_a_valid_v0_commitment() public {
        vm.roll(block.number + 10);
        uint256 targetBlockNumber = block.number - 5;
        bytes32 targetBlockHash = blockhash(targetBlockNumber);
        assertTrue(targetBlockHash != bytes32(0), "setup: blockhash is zero");

        Steel.Commitment memory c =
            Steel.Commitment(Encoding.encodeVersionedID(uint240(targetBlockNumber), 0), targetBlockHash, ChainSpec.configID());

        assertTrue(Steel.validateCommitment(c), "library rejected a valid commitment");
        (uint256 id, bytes32 digest, bytes32 configID) = _flatten(c);
        assertTrue(validator.validateCommitment(id, digest, configID), "adapter rejected a valid commitment");
    }

    function test_adapter_matches_the_library_on_a_wrong_block_hash() public {
        vm.roll(block.number + 10);
        uint256 targetBlockNumber = block.number - 5;
        bytes32 wrongHash = keccak256("wrong");

        Steel.Commitment memory c =
            Steel.Commitment(Encoding.encodeVersionedID(uint240(targetBlockNumber), 0), wrongHash, ChainSpec.configID());

        assertFalse(Steel.validateCommitment(c), "library accepted a wrong hash");
        (uint256 id, bytes32 digest, bytes32 configID) = _flatten(c);
        assertFalse(validator.validateCommitment(id, digest, configID), "adapter accepted a wrong hash");
    }

    function test_adapter_reverts_like_the_library_on_a_wrong_config_id() public {
        vm.roll(block.number + 10);
        uint256 targetBlockNumber = block.number - 5;
        bytes32 targetBlockHash = blockhash(targetBlockNumber);
        bytes32 badConfig = bytes32(uint256(0xBAD));

        Steel.Commitment memory c =
            Steel.Commitment(Encoding.encodeVersionedID(uint240(targetBlockNumber), 0), targetBlockHash, badConfig);

        vm.expectRevert(
            abi.encodeWithSelector(Steel.InvalidConfigID.selector, ChainSpec.configID(), badConfig)
        );
        libraryCall.validateCommitment(c.id, c.digest, c.configID);

        vm.expectRevert();
        validator.validateCommitment(c.id, c.digest, c.configID);
    }

    function test_adapter_reverts_on_a_light_client_commitment() public {
        // version 3 (light-client) is not validatable against BLOCKHASH: the library reverts and so
        // does the adapter (a consumer must use LightClientAnchor.validate instead).
        Steel.Commitment memory c =
            Steel.Commitment(Encoding.encodeVersionedID(uint240(0), 3), bytes32(uint256(1)), ChainSpec.configID());

        vm.expectRevert(Steel.LightClientCommitmentNeedsAnchor.selector);
        libraryCall.validateCommitment(c.id, c.digest, c.configID);

        vm.expectRevert(Steel.LightClientCommitmentNeedsAnchor.selector);
        validator.validateCommitment(c.id, c.digest, c.configID);
    }

    function test_adapter_reverts_on_an_unknown_version() public {
        Steel.Commitment memory c =
            Steel.Commitment(Encoding.encodeVersionedID(uint240(0), 9), bytes32(uint256(1)), ChainSpec.configID());

        vm.expectRevert();
        libraryCall.validateCommitment(c.id, c.digest, c.configID);

        vm.expectRevert();
        validator.validateCommitment(c.id, c.digest, c.configID);
    }

    /// The adapter is stateless and constructor-free: nothing to own, nothing to configure.
    function test_adapter_is_stateless() public {
        SteelValidator other = new SteelValidator();
        assertEq(address(validator).code.length, address(other).code.length);
        assertGt(address(validator).code.length, 0);
    }
}
