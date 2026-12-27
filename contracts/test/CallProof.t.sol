// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {CallProof} from "../src/CallProof.sol";
import {CallProofVerifier, CallProofDirect, CallQuery, ICallProof, ICallProofReceiptValidator} from "../src/CallProof.sol";
import {ChainSpec, Steel} from "../src/Steel.sol";

contract StubReceipts is ICallProofReceiptValidator {
    bytes32 public expectedImage;
    mapping(bytes32 => bool) public allow;

    function setAllow(bytes32 image, bool ok) external {
        allow[image] = ok;
    }

    function verifyJournal(bytes32 imageId, bytes calldata, bytes calldata) external view returns (bool) {
        return allow[imageId];
    }
}

contract CallProofTest is Test {
    StubReceipts internal receipts;
    CallProofVerifier internal verifier;
    address internal target = address(0xAaAa);

    bytes32 internal constant MAGIC = bytes4(0x1626ba7e);
    address internal signer = address(0x516E);

    uint256 internal targetBlock;

    function setUp() public {
        vm.chainId(ChainSpec.STEEL_TEST_PRAGUE_CHAIN_ID);
        // forge's block 0 has no hash; roll forward so a recent blockhash exists
        vm.roll(20);
        targetBlock = block.number - 5;
        receipts = new StubReceipts();
        verifier = new CallProofVerifier(receipts, bytes32(uint256(1)));
    }

    /// Build a journal: a real 96-byte commitment (the current block) plus the encoded calls.
    function _journal(CallProof.CallResult[] memory calls) internal view returns (bytes memory) {
        bytes memory commitment = abi.encode(
            Steel.Commitment({
                id: targetBlock,
                digest: blockhash(targetBlock),
                configID: ChainSpec.configID()
            })
        );
        return abi.encodePacked(commitment, abi.encode(calls));
    }

    /// A one-segment call with the whole calldata shown.
    function _oneCall(bytes32 callDataHash, bool success, bytes memory ret)
        internal
        view
        returns (CallProof.CallResult[] memory)
    {
        CallProof.Segment[] memory segs = new CallProof.Segment[](1);
        segs[0] = CallProof.Segment({
            offset: 0,
            length: 4,
            hash: callDataHash,
            data: hex"deadbeef"
        , kind: 0});
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: target,
            callDataHash: callDataHash,
            callDataLength: 4,
            gasLimit: 100_000_000,
            gasUsed: 21_000,
            success: success,
            returnData: ret,
            segments: segs
        });
        return calls;
    }

    /// A hidden-only call: one segment with data empty, hash committed.
    function _hiddenCall(bytes32 callDataHash, uint64 len, bool success, bytes memory ret)
        internal
        view
        returns (CallProof.CallResult[] memory)
    {
        CallProof.Segment[] memory segs = new CallProof.Segment[](1);
        segs[0] = CallProof.Segment({offset: 0, length: len, hash: callDataHash, data: hex"", kind: 0});
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: target,
            callDataHash: callDataHash,
            callDataLength: len,
            gasLimit: 100_000_000,
            gasUsed: 21_000,
            success: success,
            returnData: ret,
            segments: segs
        });
        return calls;
    }

    function test_decode_roundtrip() public view {
        bytes32 h = keccak256(hex"deadbeef");
        CallProof.CallResult[] memory calls = _oneCall(h, true, hex"deadbeef");
        CallProof.Proof memory p = CallProof.decode(_journal(calls));
        assertEq(p.calls.length, 1);
        assertEq(p.calls[0].target, target);
        assertEq(p.calls[0].gasLimit, 100_000_000);
        assertTrue(p.calls[0].success);
        assertEq(p.calls[0].returnData, hex"deadbeef");
        assertEq(p.calls[0].segments.length, 1);
        assertEq(p.calls[0].segments[0].data, hex"deadbeef");
    }

    function test_decode_rejectsTrailingData() public {
        CallProof.CallResult[] memory calls = _oneCall(bytes32(0), true, hex"");
        bytes memory j = abi.encodePacked(_journal(calls), uint256(1));
        vm.expectRevert();
        this.decodeExternal(j);
    }

    function test_decode_rejectsShort() public {
        bytes memory j = new bytes(100);
        vm.expectRevert();
        this.decodeExternal(j);
    }

    /// --- segment invariants -------------------------------------------------------------

    function test_decode_rejectsNonContiguousSegments() public {
        CallProof.Segment[] memory segs = new CallProof.Segment[](2);
        segs[0] = CallProof.Segment({offset: 0, length: 4, hash: keccak256(hex"aaaa"), data: hex"", kind: 0});
        segs[1] = CallProof.Segment({offset: 8, length: 4, hash: keccak256(hex"bbbb"), data: hex"", kind: 0});
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: target,
            callDataHash: keccak256(hex"aaaabbbb"),
            callDataLength: 12,
            gasLimit: 1,
            gasUsed: 1,
            success: true,
            returnData: hex"",
            segments: segs
        });
        vm.expectRevert();
        this.decodeExternal(_journal(calls));
    }

    function test_decode_rejectsSegmentLengthMismatch() public {
        CallProof.Segment[] memory segs = new CallProof.Segment[](1);
        // declared length 8, actual shown data 4
        segs[0] = CallProof.Segment({offset: 0, length: 8, hash: keccak256(hex"aaaa"), data: hex"aaaa", kind: 0});
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: target,
            callDataHash: keccak256(hex"aaaa"),
            callDataLength: 8,
            gasLimit: 1,
            gasUsed: 1,
            success: true,
            returnData: hex"",
            segments: segs
        });
        vm.expectRevert();
        this.decodeExternal(_journal(calls));
    }

    function test_decode_rejectsShownHashMismatch() public {
        CallProof.Segment[] memory segs = new CallProof.Segment[](1);
        segs[0] = CallProof.Segment({
            offset: 0,
            length: 4,
            hash: keccak256(hex"ffff"), // wrong
            data: hex"aaaa"
        , kind: 0});
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: target,
            callDataHash: keccak256(hex"aaaa"),
            callDataLength: 4,
            gasLimit: 1,
            gasUsed: 1,
            success: true,
            returnData: hex"",
            segments: segs
        });
        vm.expectRevert();
        this.decodeExternal(_journal(calls));
    }

    function test_decode_rejectsLengthCoversNotCalldata() public {
        CallProof.Segment[] memory segs = new CallProof.Segment[](1);
        segs[0] = CallProof.Segment({offset: 0, length: 4, hash: keccak256(hex"aaaa"), data: hex"aaaa", kind: 0});
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: target,
            callDataHash: keccak256(hex"aaaa"),
            callDataLength: 8, // segments cover only 4
            gasLimit: 1,
            gasUsed: 1,
            success: true,
            returnData: hex"",
            segments: segs
        });
        vm.expectRevert();
        this.decodeExternal(_journal(calls));
    }

    function test_decode_rejectsFullyShownCallDataHashMismatch() public {
        CallProof.Segment[] memory segs = new CallProof.Segment[](1);
        segs[0] = CallProof.Segment({offset: 0, length: 4, hash: keccak256(hex"aaaa"), data: hex"aaaa", kind: 0});
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: target,
            callDataHash: keccak256(hex"bbbb"), // wrong (shown data is aaaa)
            callDataLength: 4,
            gasLimit: 1,
            gasUsed: 1,
            success: true,
            returnData: hex"",
            segments: segs
        });
        vm.expectRevert();
        this.decodeExternal(_journal(calls));
    }

    /// A hidden segment is not length-checked against declared data (data is empty), and a call
    /// with any hidden segment is NOT re-hashed against callDataHash — the receipt binds both.
    function test_decode_acceptsHiddenSegment() public view {
        bytes32 callDataHash = keccak256(hex"decafbad");
        CallProof.CallResult[] memory calls = _hiddenCall(callDataHash, 4, true, hex"");
        CallProof.Proof memory p = CallProof.decode(_journal(calls));
        assertEq(p.calls[0].segments.length, 1);
        assertEq(p.calls[0].segments[0].data.length, 0);
        assertEq(p.calls[0].segments[0].hash, callDataHash);
    }

    /// --- segmented verification: the ERC-1271 signature aggregation case -----------------

    /// `isValidSignature(bytes32 digest, bytes signature)`: segment 0 is the shown head
    /// (selector + digest), segment 1 is the hidden signature (kept in-proof), and the call
    /// returns the ERC-1271 magic value.
    function _erc1271Journal() internal view returns (bytes memory journal, bytes32 headHash) {
        bytes32 digest = keccak256("message-to-sign");
        bytes memory head = abi.encodePacked(bytes4(0x1626ba7e), digest); // selector + digest
        bytes memory sig = new bytes(300);
        for (uint256 i = 0; i < sig.length; i++) {
            sig[i] = bytes1(uint8(i));
        }
        headHash = keccak256(head);
        bytes32 sigHash = keccak256(sig);
        bytes32 wholeHash = keccak256(abi.encodePacked(head, sig));

        CallProof.Segment[] memory segs = new CallProof.Segment[](2);
        segs[0] = CallProof.Segment({
            offset: 0,
            length: uint64(head.length),
            hash: headHash,
            data: head
        , kind: 0});
        segs[1] = CallProof.Segment({
            offset: uint64(head.length),
            length: uint64(sig.length),
            hash: sigHash,
            data: hex"" // hidden
        , kind: 0});

        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: signer,
            callDataHash: wholeHash,
            callDataLength: uint64(head.length + sig.length),
            gasLimit: 100_000_000,
            gasUsed: 81_891,
            success: true,
            returnData: abi.encodePacked(MAGIC),
            segments: segs
        });
        return (_journal(calls), headHash);
    }

    function test_erc1271_segmentReturn_hiddenSignature() public {
        (bytes memory journal, bytes32 headHash) = _erc1271Journal();
        receipts.setAllow(bytes32(uint256(1)), true);
        uint64 used = verifier.requireSegmentReturn(
            journal,
            hex"",
            signer,
            0,
            headHash,
            keccak256(abi.encodePacked(MAGIC))
        );
        assertEq(used, 81_891);
    }

    function test_erc1271_shownSegmentReturn() public {
        (bytes memory journal, bytes32 headHashUnused) = _erc1271Journal();
        headHashUnused;
        bytes memory head = abi.encodePacked(bytes4(0x1626ba7e), keccak256("message-to-sign"));
        receipts.setAllow(bytes32(uint256(1)), true);
        uint64 used = verifier.requireShownSegmentReturn(
            journal,
            hex"",
            signer,
            0,
            head,
            keccak256(abi.encodePacked(MAGIC))
        );
        assertEq(used, 81_891);
    }

    /// The hidden signature is never shown, yet the segment hash still finds the call.
    function test_erc1271_hiddenSegmentStillFindable() public {
        (bytes memory journal, bytes32 headHash) = _erc1271Journal();
        receipts.setAllow(bytes32(uint256(1)), true);
        CallProof.Proof memory p = verifier.verifiedJournal(journal, hex"");
        assertEq(p.calls[0].segments.length, 2);
        // the hidden segment's data is empty, but its hash is committed
        assertEq(p.calls[0].segments[1].data.length, 0);
        bytes32 sigHash = keccak256(abi.encodePacked(_sigBytes()));
        assertEq(p.calls[0].segments[1].hash, sigHash);
        (bool found,) = CallProof.findSegmentCall(p, signer, 0, headHash);
        assertTrue(found, "head segment must be findable");
    }

    /// A hidden segment cannot be required as a *shown* segment.
    function test_erc1271_hiddenSegmentNotShown() public {
        (bytes memory journal, bytes32 headHashUnused) = _erc1271Journal();
        headHashUnused;
        receipts.setAllow(bytes32(uint256(1)), true);
        bytes memory sig = _sigBytes();
        vm.expectRevert();
        verifier.requireShownSegmentReturn(
            journal, hex"", signer, 1, sig, keccak256(abi.encodePacked(MAGIC))
        );
    }

    function test_erc1271_wrongMagicFails() public {
        (bytes memory journal, bytes32 headHash) = _erc1271Journal();
        receipts.setAllow(bytes32(uint256(1)), true);
        vm.expectRevert();
        verifier.requireSegmentReturn(
            journal, hex"", signer, 0, headHash, keccak256(abi.encodePacked(bytes4(0xffffffff)))
        );
    }

    /// A receipt that rejects makes the whole journal unusable (receipt-first).
    function test_erc1271_receiptMustAllow() public {
        (bytes memory journal, bytes32 headHash) = _erc1271Journal();
        // allow not set → verifyJournal returns false
        vm.expectRevert();
        verifier.requireSegmentReturn(
            journal, hex"", signer, 0, headHash, keccak256(abi.encodePacked(MAGIC))
        );
    }

    /// External entry so reverts surface at the cheatcode's call depth.
    function decodeExternal(bytes calldata journal) external pure returns (CallProof.Proof memory) {
        return CallProof.decode(journal);
    }

    function _sigBytes() internal pure returns (bytes memory sig) {
        sig = new bytes(300);
        for (uint256 i = 0; i < sig.length; i++) {
            sig[i] = bytes1(uint8(i));
        }
    }

    /// Cross-language ABI pin: this journal is produced by the Rust `steel_callproof::journal`
    /// (see `crates/steel-callproof/tests/segments.rs::cross_language_vector_hex`) for a
    /// segmented ERC-1271-shaped call (selector shown, 32-byte argument hidden), and must decode
    /// here with the exact same segment table. If the Rust or Solidity struct layout drifts,
    /// this fails.
    function test_CrossLanguage_SegmentedJournalDecodes() public pure {
        bytes memory journal = hex"000000000000000000000000000000000000000000000000000000000000000722222222222222222222222222222222222222222222222222222222222222223333333333333333333333333333333333333333333333333333333333333333000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa92d0f64821bb7f3774e882005313b1961071478cabfd13a3646690cba3d9ea1400000000000000000000000000000000000000000000000000000000000000240000000000000000000000000000000000000000000000000000000005f5e100000000000000000000000000000000000000000000000000000000000000520800000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000014000000000000000000000000000000000000000000000000000000000000000041626ba7e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000012000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004f2ceb9868ddc0e836fcf6e24a4c736ba1c04bb780b47c48c0d73f66b475fb76600000000000000000000000000000000000000000000000000000000000000a0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000041626ba7e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000020b569321de72d0af89c2fb48a484de3fc9343f31600ae1f3e13d633cb48cbf81600000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
        CallProof.Proof memory p = CallProof.decode(journal);
        assertEq(p.calls.length, 1);
        assertEq(p.calls[0].target, address(0xaAaAaAaaAaAaAaaAaAAAAAAAAaaaAaAaAaaAaaAa));
        assertEq(p.calls[0].callDataLength, 36);
        assertEq(p.calls[0].gasLimit, 100_000_000);
        assertEq(p.calls[0].gasUsed, 21_000);
        assertTrue(p.calls[0].success);
        assertEq(p.calls[0].returnData, hex"1626ba7e");
        assertEq(p.calls[0].segments.length, 2);
        // shown selector
        assertEq(p.calls[0].segments[0].offset, 0);
        assertEq(p.calls[0].segments[0].length, 4);
        assertEq(p.calls[0].segments[0].data, hex"1626ba7e");
        // hidden argument: data empty, hash committed, contiguous at offset 4
        assertEq(p.calls[0].segments[1].offset, 4);
        assertEq(p.calls[0].segments[1].length, 32);
        assertEq(p.calls[0].segments[1].data.length, 0);
        assertEq(p.calls[0].segments[1].hash, keccak256(bytes.concat(bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111)))));
    }

    /// Aggregation: one journal holds N ERC-1271 verifications, each with its signature hidden.
    /// One receipt authenticates all of them; two shown heads are enough to query each.
    function test_erc1271_aggregatesSeveralHiddenSignatures() public {
        bytes32 digest = keccak256("batch message");
        bytes memory head = abi.encodePacked(bytes4(0x1626ba7e), digest);
        bytes32 headHash = keccak256(head);
        uint64 headLen = uint64(head.length);

        CallProof.CallResult[] memory calls = new CallProof.CallResult[](3);
        for (uint256 n = 0; n < 3; n++) {
            bytes memory sig = new bytes(200 + n * 50); // different signature sizes
            for (uint256 i = 0; i < sig.length; i++) {
                sig[i] = bytes1(uint8(i + n));
            }
            CallProof.Segment[] memory segs = new CallProof.Segment[](2);
            segs[0] = CallProof.Segment({offset: 0, length: headLen, hash: headHash, data: head, kind: 0});
            segs[1] = CallProof.Segment({
                offset: headLen,
                length: uint64(sig.length),
                hash: keccak256(sig),
                data: hex""
            , kind: 0});
            calls[n] = CallProof.CallResult({
                target: address(uint160(0x1000 + n)),
                callDataHash: keccak256(abi.encodePacked(head, sig)),
                callDataLength: headLen + uint64(sig.length),
                gasLimit: 100_000_000,
                gasUsed: 81_891,
                success: true,
                returnData: abi.encodePacked(MAGIC),
                segments: segs
            });
        }
        bytes memory journal = _journal(calls);
        receipts.setAllow(bytes32(uint256(1)), true);
        bytes32 magicHash = keccak256(abi.encodePacked(MAGIC));
        for (uint256 n = 0; n < 3; n++) {
            uint64 used = verifier.requireShownSegmentReturn(
                journal, hex"", address(uint160(0x1000 + n)), 0, head, magicHash
            );
            assertEq(used, 81_891);
        }
        // the journal decodes with every signature hidden
        CallProof.Proof memory p = verifier.verifiedJournal(journal, hex"");
        assertEq(p.calls.length, 3);
        for (uint256 n = 0; n < 3; n++) {
            assertEq(p.calls[n].segments[1].data.length, 0);
        }
    }

    /// A call whose only segment is hidden can still be matched by its segment hash.
    function test_hiddenOnlyCallMatchesBySegmentHash() public {
        bytes32 whole = keccak256(hex"decafbad");
        CallProof.CallResult[] memory calls = _hiddenCall(whole, 4, true, abi.encodePacked(MAGIC));
        bytes memory journal = _journal(calls);
        receipts.setAllow(bytes32(uint256(1)), true);
        verifier.requireSegmentReturn(
            journal, hex"", target, 0, whole, keccak256(abi.encodePacked(MAGIC))
        );
    }

    /// --- non-ZK direct path ---------------------------------------------------------------

    /// Etch a runtime onto a fresh address (`vm.etch`) and return it.
    function _etched(string memory hexRuntime) internal returns (address a) {
        a = address(uint160(uint256(keccak256(bytes(hexRuntime))) | 0x1000));
        vm.etch(a, vm.parseBytes(hexRuntime));
    }

    function _deployDirectTargets() internal returns (address ping, address echo) {
        ping = _etched("0x602a60005260206000f3");
        echo = _etched("0x60003560005260206000f3");
    }

    function test_direct_returnsExpectedValue() public {
        (address ping,) = _deployDirectTargets();
        CallProofDirect direct = new CallProofDirect();
        CallQuery memory q = CallQuery({target: ping, data: hex"", gasLimit: 100_000});
        uint64 used = direct.requireQueryReturnRaw(q, abi.encode(uint256(42)), "");
        assertGt(used, 0, "direct call must report gas used");
    }

    function test_direct_rejectsWrongReturn() public {
        (address ping,) = _deployDirectTargets();
        CallProofDirect direct = new CallProofDirect();
        CallQuery memory q = CallQuery({target: ping, data: hex"", gasLimit: 100_000});
        vm.expectRevert();
        direct.requireQueryReturnRaw(q, abi.encode(uint256(43)), "");
    }

    function test_direct_rejectsFailedCall() public {
        CallProofDirect direct = new CallProofDirect();
        // reverting target: PUSH1 0 PUSH1 0 REVERT
        address reverts = _etched("0x60006000fd");
        CallQuery memory q = CallQuery({target: reverts, data: hex"", gasLimit: 100_000});
        vm.expectRevert();
        direct.requireQueryReturnRaw(q, hex"", "");
    }

    function test_direct_isNotStateMutating() public {
        // a target that SSTOREs: under STATICCALL it fails
        (address ping,) = _deployDirectTargets();
        // SSTORE runtime: PUSH1 1 PUSH1 0 SSTORE  (selector-less; will be static-called)
        address stores = _etched("0x6001600055");
        CallProofDirect direct = new CallProofDirect();
        CallQuery memory q = CallQuery({target: stores, data: hex"", gasLimit: 100_000});
        vm.expectRevert();
        direct.requireQueryReturnRaw(q, hex"", "");
        // and the ping target still works
        CallQuery memory q2 = CallQuery({target: ping, data: hex"", gasLimit: 100_000});
        direct.requireQueryReturnRaw(q2, abi.encode(uint256(42)), "");
    }

    function test_direct_encodesArgumentThroughCalldata() public {
        (, address echo) = _deployDirectTargets();
        CallProofDirect direct = new CallProofDirect();
        bytes32 arg = bytes32(uint256(0x1234));
        CallQuery memory q = CallQuery({target: echo, data: abi.encode(arg), gasLimit: 100_000});
        direct.requireQueryReturnRaw(q, abi.encode(arg), "");
    }

    /// The seam: a consumer written against `ICallProof` works with the direct implementation.
    function test_direct_satisfiesSeam() public {
        (address ping,) = _deployDirectTargets();
        ICallProof seam = ICallProof(address(new CallProofDirect()));
        CallQuery memory q = CallQuery({target: ping, data: hex"", gasLimit: 100_000});
        uint64 used = seam.requireQueryReturnRaw(q, abi.encode(uint256(42)), "");
        assertGt(used, 0);
    }

    function test_direct_rejectsUnexpectedProof() public {
        (address ping,) = _deployDirectTargets();
        CallProofDirect direct = new CallProofDirect();
        CallQuery memory q = CallQuery({target: ping, data: hex"", gasLimit: 100_000});
        vm.expectRevert();
        direct.requireQueryReturnRaw(q, abi.encode(uint256(42)), hex"deadbeef");
    }


    /// The zkVM verifier satisfies the same `ICallProof` seam, with
    /// `proof = abi.encode(journal, seal)`.
    function test_zkvmVerifier_satisfiesSeam() public {
        address tgt = _etched("0x602a60005260206000f3");
        // a call with EMPTY calldata, one shown segment of length 0? empty calldata has no
        // segments; use one hidden-free approach: a 4-byte calldata with one shown segment.
        bytes memory data = hex"deadbeef";
        CallProof.Segment[] memory segs = new CallProof.Segment[](1);
        segs[0] = CallProof.Segment({offset: 0, length: 4, hash: keccak256(data), data: data, kind: 0});
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: tgt,
            callDataHash: keccak256(data),
            callDataLength: 4,
            gasLimit: 100_000,
            gasUsed: 21_000,
            success: true,
            returnData: hex"deadbeef",
            segments: segs
        });
        bytes memory journal = _journal(calls);
        receipts.setAllow(bytes32(uint256(1)), true);
        ICallProof seam = ICallProof(address(verifier));
        CallQuery memory q = CallQuery({target: tgt, data: data, gasLimit: 100_000});
        uint64 used = seam.requireQueryReturnRaw(q, hex"deadbeef", abi.encode(journal, hex""));
        assertEq(used, 21_000);
    }

    function test_zkvmVerifier_rejectsEmptyProof() public {
        ICallProof seam = ICallProof(address(verifier));
        CallQuery memory q = CallQuery({target: address(1), data: hex"", gasLimit: 1});
        vm.expectRevert();
        seam.requireQueryReturnRaw(q, hex"", hex"");
    }


    /// --- 1. batch require: one receipt, many call checks ---------------------------------

    function test_requireCallsReturn_batch() public {
        // build a journal with 2 calls, then require both against one receipt
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](2);
        bytes memory d0 = hex"deadbeef";
        bytes memory d1 = hex"cafebabe";
        for (uint256 i = 0; i < 2; i++) {
            bytes memory d = i == 0 ? d0 : d1;
            CallProof.Segment[] memory segs = new CallProof.Segment[](1);
            segs[0] = CallProof.Segment({offset: 0, length: 4, hash: keccak256(d), data: d, kind: 0});
            calls[i] = CallProof.CallResult({
                target: address(uint160(0x100 + i)),
                callDataHash: keccak256(d),
                callDataLength: 4,
                gasLimit: 100_000,
                gasUsed: 21_000,
                success: true,
                returnData: abi.encode(uint256(i + 1)),
                segments: segs
            });
        }
        bytes memory journal = _journal(calls);
        receipts.setAllow(bytes32(uint256(1)), true);

        address[] memory targets = new address[](2);
        bytes32[] memory cdh = new bytes32[](2);
        bytes32[] memory rdh = new bytes32[](2);
        for (uint256 i = 0; i < 2; i++) {
            targets[i] = address(uint160(0x100 + i));
            cdh[i] = keccak256(i == 0 ? d0 : d1);
            rdh[i] = keccak256(abi.encode(uint256(i + 1)));
        }
        uint64 gasSum = verifier.requireCallsReturn(journal, hex"", targets, cdh, rdh);
        assertEq(gasSum, 42_000, "sum of the proven gas costs");
    }

    function test_requireCallsReturn_rejectsWrongLengths() public {
        address[] memory targets = new address[](2);
        bytes32[] memory cdh = new bytes32[](1);
        bytes32[] memory rdh = new bytes32[](2);
        vm.expectRevert();
        verifier.requireCallsReturn(hex"", hex"", targets, cdh, rdh);
    }

    /// --- 2. blob segments: versioned hash + kind checks ------------------------------------

    function test_decode_acceptsBlobSegmentWithVersionedHash() public view {
        // a blob segment: kind 1 (raw), hash = 0x01 || sha256(blob)[1:]
        bytes memory blob = hex"0102030405060708";
        bytes32 vh = sha256(blob);
        vh = (vh & 0x00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) | bytes32(uint256(0x01) << 248);
        CallProof.Segment[] memory segs = new CallProof.Segment[](1);
        segs[0] = CallProof.Segment({offset: 0, length: 8, hash: vh, data: blob, kind: 1});
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: address(0xbeef),
            callDataHash: keccak256(blob),
            callDataLength: 8,
            gasLimit: 1,
            gasUsed: 1,
            success: true,
            returnData: hex"",
            segments: segs
        });
        // needs a valid commitment head; use the journal builder from a helper
        CallProof.Proof memory p = _decodeWithCommitment(abi.encode(calls));
        assertEq(p.calls[0].segments[0].kind, 1);
        assertEq(p.calls[0].segments[0].hash, vh);
    }

    function test_decode_rejectsUnknownSegmentKind() public {
        CallProof.Segment[] memory segs = new CallProof.Segment[](1);
        segs[0] = CallProof.Segment({offset: 0, length: 4, hash: keccak256(hex"aaaa"), data: hex"aaaa", kind: 9});
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: address(0xbeef),
            callDataHash: keccak256(hex"aaaa"),
            callDataLength: 4,
            gasLimit: 1,
            gasUsed: 1,
            success: true,
            returnData: hex"",
            segments: segs
        });
        vm.expectRevert();
        this.decodeExternal(_wrapCalls(abi.encode(calls)));
    }

    function test_decode_rejectsBlobSegmentWithKeccakHash() public {
        // a kind=1 (blob) segment whose hash is keccak (not the versioned hash) must fail
        CallProof.Segment[] memory segs = new CallProof.Segment[](1);
        segs[0] = CallProof.Segment({offset: 0, length: 4, hash: keccak256(hex"aaaa"), data: hex"aaaa", kind: 1});
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: address(0xbeef),
            callDataHash: keccak256(hex"aaaa"),
            callDataLength: 4,
            gasLimit: 1,
            gasUsed: 1,
            success: true,
            returnData: hex"",
            segments: segs
        });
        vm.expectRevert();
        this.decodeExternal(_wrapCalls(abi.encode(calls)));
    }

    /// Wrap an encoded CallResult[] into a journal with a valid commitment head.
    function _wrapCalls(bytes memory callsEncoded) internal view returns (bytes memory) {
        bytes memory commitment = abi.encode(Steel.Commitment({
            id: targetBlock,
            digest: blockhash(targetBlock),
            configID: ChainSpec.configID()
        }));
        return abi.encodePacked(commitment, callsEncoded);
    }

    function _decodeWithCommitment(bytes memory callsEncoded) internal view returns (CallProof.Proof memory) {
        return CallProof.decode(_wrapCalls(callsEncoded));
    }

}
