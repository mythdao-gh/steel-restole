// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {ICallProofReceiptValidator} from "../src/CallProof.sol";
import {
    IVerifyImageId,
    ISha256Verifier,
    IAirbenderVerifier,
    Risc0ReceiptValidator,
    Sha256ReceiptValidator,
    AirbenderReceiptValidator,
    CompositeReceipts
} from "../src/ReceiptValidators.sol";

/// A risc0-style verifier: reverts unless the digest is the expected sha256 seal pair.
contract StubRisc0Verifier is IVerifyImageId {
    bytes32 public expectedImage;
    bytes32 public expectedDigest;
    bool public accept = true;

    function set(bytes32 image, bytes32 digest) external {
        expectedImage = image;
        expectedDigest = digest;
    }

    function setAccept(bool a) external {
        accept = a;
    }

    function verify(bytes calldata, bytes32 imageId, bytes32 journalDigest) external view {
        require(accept && imageId == expectedImage && journalDigest == expectedDigest, "risc0");
    }
}

contract StubShaVerifier is ISha256Verifier {
    bytes32 public expectedImage;
    bytes32 public expectedDigest;

    function set(bytes32 image, bytes32 digest) external {
        expectedImage = image;
        expectedDigest = digest;
    }

    function verify(bytes32 programId, bytes32 digest, bytes calldata) external view returns (bool) {
        return programId == expectedImage && digest == expectedDigest;
    }
}

contract StubAirbenderVerifier is IAirbenderVerifier {
    bytes32 public expectedImage;
    bytes32 public expectedDigest;

    function set(bytes32 image, bytes32 digest) external {
        expectedImage = image;
        expectedDigest = digest;
    }

    function verify(bytes32 programId, bytes32 digest, bytes calldata) external view returns (bool) {
        return programId == expectedImage && digest == expectedDigest;
    }
}

contract ReceiptValidatorsTest is Test {
    bytes internal journal = abi.encodePacked(bytes32(uint256(1)), bytes32(uint256(2)), bytes32(uint256(3)));
    bytes32 internal constant IMAGE = bytes32(uint256(0xA11CE));
    bytes32 internal constant IMAGE2 = bytes32(uint256(0xB0B));

    StubRisc0Verifier internal risc0Verifier;
    StubShaVerifier internal shaVerifier;
    StubAirbenderVerifier internal airbenderVerifier;

    function setUp() public {
        risc0Verifier = new StubRisc0Verifier();
        shaVerifier = new StubShaVerifier();
        airbenderVerifier = new StubAirbenderVerifier();
    }

    // ---- per-backend adapters ------------------------------------------------------------

    function test_risc0_adapter_hashes_the_journal_with_sha256() public {
        risc0Verifier.set(IMAGE, sha256(journal));
        Risc0ReceiptValidator v = new Risc0ReceiptValidator(risc0Verifier);
        assertTrue(v.verifyJournal(IMAGE, journal, hex"01"));
        // wrong image fails closed
        assertFalse(v.verifyJournal(IMAGE2, journal, hex"01"));
        // zero image fails closed
        assertFalse(v.verifyJournal(bytes32(0), journal, hex"01"));
    }

    function test_risc0_adapter_rejects_a_zero_verifier() public {
        vm.expectRevert(Risc0ReceiptValidator.ZeroVerifier.selector);
        new Risc0ReceiptValidator(IVerifyImageId(address(0)));
    }

    function test_risc0_adapter_returns_false_when_verifier_reverts() public {
        risc0Verifier.set(IMAGE, sha256(journal));
        risc0Verifier.setAccept(false);
        Risc0ReceiptValidator v = new Risc0ReceiptValidator(risc0Verifier);
        assertFalse(v.verifyJournal(IMAGE, journal, hex"01"));
    }

    function test_sha256_adapter_uses_sha256_of_the_journal() public {
        shaVerifier.set(IMAGE, sha256(journal));
        Sha256ReceiptValidator v = new Sha256ReceiptValidator(shaVerifier);
        assertTrue(v.verifyJournal(IMAGE, journal, hex"deadbeef"));
        // a keccak digest is NOT what this adapter computes
        shaVerifier.set(IMAGE, keccak256(journal));
        assertFalse(v.verifyJournal(IMAGE, journal, hex"deadbeef"));
    }

    function test_airbender_adapter_uses_keccak256_of_the_journal() public {
        airbenderVerifier.set(IMAGE, keccak256(journal));
        AirbenderReceiptValidator v = new AirbenderReceiptValidator(airbenderVerifier);
        assertTrue(v.verifyJournal(IMAGE, journal, hex"01"));
        // a sha256 digest is NOT what this adapter computes
        airbenderVerifier.set(IMAGE, sha256(journal));
        assertFalse(v.verifyJournal(IMAGE, journal, hex"01"));
    }

    /// The cross-backend point: the same journal bytes verify through whichever adapter matches
    /// the backend that produced the seal.
    function test_same_journal_verifies_across_backends() public {
        risc0Verifier.set(IMAGE, sha256(journal));
        shaVerifier.set(IMAGE, sha256(journal));
        airbenderVerifier.set(IMAGE, keccak256(journal));

        Risc0ReceiptValidator risc0 = new Risc0ReceiptValidator(risc0Verifier);
        Sha256ReceiptValidator ziren = new Sha256ReceiptValidator(shaVerifier);
        AirbenderReceiptValidator airbender = new AirbenderReceiptValidator(airbenderVerifier);

        assertTrue(risc0.verifyJournal(IMAGE, journal, hex"01"));
        assertTrue(ziren.verifyJournal(IMAGE, journal, hex"01"));
        assertTrue(airbender.verifyJournal(IMAGE, journal, hex"01"));
    }

    // ---- composite fan-in ----------------------------------------------------------------

    function test_composite_accepts_any_backend() public {
        risc0Verifier.set(IMAGE, sha256(journal));
        airbenderVerifier.set(IMAGE2, keccak256(journal));

        CompositeReceipts.Entry[] memory entries = new CompositeReceipts.Entry[](2);
        entries[0] = CompositeReceipts.Entry({adapter: address(new Risc0ReceiptValidator(risc0Verifier)), imageId: IMAGE});
        entries[1] =
            CompositeReceipts.Entry({adapter: address(new AirbenderReceiptValidator(airbenderVerifier)), imageId: IMAGE2});
        CompositeReceipts composite = new CompositeReceipts(entries);

        assertEq(composite.entryCount(), 2);
        // a risc0 seal (attempt 0) matches; an airbender-shaped seal would match at attempt 1
        assertTrue(composite.verifyJournal(bytes32(0), journal, hex"01"));
    }

    function test_composite_rejects_when_no_backend_accepts() public {
        risc0Verifier.set(IMAGE, bytes32(uint256(0xDEAD)));
        CompositeReceipts.Entry[] memory entries = new CompositeReceipts.Entry[](1);
        entries[0] = CompositeReceipts.Entry({adapter: address(new Risc0ReceiptValidator(risc0Verifier)), imageId: IMAGE});
        CompositeReceipts composite = new CompositeReceipts(entries);
        assertFalse(composite.verifyJournal(bytes32(0), journal, hex"01"));
    }

    function test_composite_empty_fails_closed() public {
        CompositeReceipts.Entry[] memory entries = new CompositeReceipts.Entry[](0);
        CompositeReceipts composite = new CompositeReceipts(entries);
        assertFalse(composite.verifyJournal(IMAGE, journal, hex"01"));
    }

    function test_composite_rejects_zero_adapter() public {
        CompositeReceipts.Entry[] memory entries = new CompositeReceipts.Entry[](1);
        entries[0] = CompositeReceipts.Entry({adapter: address(0), imageId: IMAGE});
        vm.expectRevert(CompositeReceipts.ZeroAdapter.selector);
        new CompositeReceipts(entries);
    }

    /// A consumer can hold the composite as its `ICallProofReceiptValidator` and accept receipts
    /// from any configured backend without code changes (the seam is `verifyJournal`).
    function test_composite_is_an_ICallProofReceiptValidator() public {
        risc0Verifier.set(IMAGE, sha256(journal));
        CompositeReceipts.Entry[] memory entries = new CompositeReceipts.Entry[](1);
        entries[0] = CompositeReceipts.Entry({adapter: address(new Risc0ReceiptValidator(risc0Verifier)), imageId: IMAGE});
        CompositeReceipts composite = new CompositeReceipts(entries);

        ICallProofReceiptValidator seam = composite;
        assertTrue(seam.verifyJournal(bytes32(0), journal, hex"01"));
    }
}
