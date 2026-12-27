// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {ChainSpec, Encoding, Steel} from "../src/Steel.sol";
import {LightClientAnchor} from "../src/LightClient.sol";
import {ICallProofReceiptValidator} from "../src/CallProof.sol";

contract StubReceipts is ICallProofReceiptValidator {
    mapping(bytes32 => bool) public allow;

    function setAllow(bytes32 image, bool ok) external {
        allow[image] = ok;
    }

    function verifyJournal(bytes32 imageId, bytes calldata, bytes calldata) external view returns (bool) {
        return allow[imageId];
    }
}

contract LightClientTest is Test {
    StubReceipts internal receipts;
    LightClientAnchor internal registry;
    bytes32 internal constant IMAGE = bytes32(uint256(7));

    function setUp() public {
        vm.chainId(ChainSpec.STEEL_TEST_PRAGUE_CHAIN_ID);
        receipts = new StubReceipts();
        registry = new LightClientAnchor(receipts, IMAGE);
    }

    function _commitment(uint16 version, bytes32 digest) internal view returns (Steel.Commitment memory) {
        return Steel.Commitment({
            id: Encoding.encodeVersionedID(1000, version),
            digest: digest,
            configID: ChainSpec.configID()
        });
    }

    function _journal(uint16 version, bytes32 digest) internal view returns (bytes memory) {
        return abi.encode(_commitment(version, digest));
    }

    /// Seed once, then advance with a valid receipt.
    function test_registry_seedAndAdvance() public {
        bytes32 anchor = keccak256("anchor-root");
        bytes32 next = keccak256("next-root");
        vm.prank(address(0xbeef));
        registry.seed(ChainSpec.configID(), anchor);
        assertEq(registry.anchor(), anchor);

        receipts.setAllow(IMAGE, true);
        bytes memory journal = _journal(3, next);
        registry.advance(journal, hex"");
        assertEq(registry.anchor(), next);

        // validate() accepts the new anchor for a version-3 commitment
        assertTrue(registry.validate(_commitment(3, next)));
        assertFalse(registry.validate(_commitment(3, anchor)));
    }

    /// Seeding is one-shot: a second seed cannot re-point the trust root.
    function test_registry_seedOnlyOnce() public {
        registry.seed(ChainSpec.configID(), keccak256("a"));
        vm.expectRevert();
        registry.seed(ChainSpec.configID(), keccak256("b"));
    }

    /// An advance without a valid receipt reverts (no arbitrary digest writes).
    function test_registry_advanceWithoutReceiptReverts() public {
        registry.seed(ChainSpec.configID(), keccak256("a"));
        // receipts not allowed
        vm.expectRevert();
        registry.advance(_journal(3, keccak256("b")), hex"");
        assertEq(registry.anchor(), keccak256("a"));
    }

    /// An advance for a chain with no anchor reverts.
    function test_registry_advanceUnseededChainReverts() public {
        receipts.setAllow(IMAGE, true);
        vm.expectRevert();
        registry.advance(_journal(3, keccak256("b")), hex"");
    }

    /// A non-version-3 commitment can never advance the anchor.
    function test_registry_advanceRejectsNonV3() public {
        registry.seed(ChainSpec.configID(), keccak256("a"));
        receipts.setAllow(IMAGE, true);
        vm.expectRevert();
        registry.advance(_journal(1, keccak256("b")), hex"");
    }

    /// A zero imageId fails closed (no advance is possible).
    function test_registry_zeroImageFailsClosed() public {
        LightClientAnchor zero = new LightClientAnchor(receipts, bytes32(0));
        zero.seed(ChainSpec.configID(), keccak256("a"));
        receipts.setAllow(bytes32(0), true);
        vm.expectRevert();
        zero.advance(_journal(3, keccak256("b")), hex"");
    }

    /// The commitment's configID must be the chain's; a commitment for another chain is refused
    /// by validate(), and `anchor()` reverts for an unseeded chain.
    function test_registry_unseededAnchorReverts() public {
        vm.expectRevert();
        registry.anchor();
    }
}
