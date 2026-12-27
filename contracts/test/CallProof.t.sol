// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";

import {CallProof} from "../src/CallProof.sol";
import {CallProofVerifier, ICallProofReceiptValidator} from "../src/CallProof.sol";
import {Steel} from "../src/Steel.sol";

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

    function setUp() public {
        receipts = new StubReceipts();
        verifier = new CallProofVerifier(receipts, bytes32(uint256(1)));
    }

    /// Build a journal: a real 96-byte commitment (the current block) plus the encoded calls.
    function _journal(CallProof.CallResult[] memory calls) internal view returns (bytes memory) {
        bytes memory commitment = abi.encode(Steel.Commitment({
            id: uint256(block.number),
            digest: blockhash(block.number - 1),
            configID: bytes32(0)
        }));
        return abi.encodePacked(commitment, abi.encode(calls));
    }

    function _oneCall(bytes32 callDataHash, bool success, bytes memory ret)
        internal
        view
        returns (CallProof.CallResult[] memory)
    {
        CallProof.CallResult[] memory calls = new CallProof.CallResult[](1);
        calls[0] = CallProof.CallResult({
            target: target,
            callDataHash: callDataHash,
            gasLimit: 100_000_000,
            gasUsed: 21_000,
            success: success,
            returnData: ret
        });
        return calls;
    }

    function test_decode_roundtrip() public view {
        CallProof.CallResult[] memory calls = _oneCall(bytes32(uint256(7)), true, hex"deadbeef");
        CallProof.Proof memory p = CallProof.decode(_journal(calls));
        assertEq(p.calls.length, 1);
        assertEq(p.calls[0].target, target);
        assertEq(p.calls[0].gasLimit, 100_000_000);
        assertTrue(p.calls[0].success);
        assertEq(p.calls[0].returnData, hex"deadbeef");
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

    /// External entry so reverts surface at the cheatcode's call depth.
    function decodeExternal(bytes calldata journal) external pure returns (CallProof.Proof memory) {
        return CallProof.decode(journal);
    }
}
