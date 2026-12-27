// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Steel} from "./Steel.sol";

/// @title CallProof — the Solidity half of the call-proof utility.
/// @notice A zkVM guest executes a set of EVM calls against a committed block's state (with an
/// arbitrary, block-unbounded gas limit per call) and commits
/// `Steel.Commitment ‖ abi.encode(CallResult[])`. This library decodes that journal; a consumer
/// contract checks the receipt and commitment, then asks about individual calls.
///
/// ## Journal layout
///
///   offset 0..96    Steel.Commitment abi_encode(): (uint256 id, bytes32 digest, bytes32 configID)
///   offset 96..     abi_encode_params(CallResult[])
///
/// where
///   struct CallResult {
///       address target;       // call target
///       bytes32 callDataHash; // keccak256(calldata)
///       uint64 gasLimit;      // gas limit the guest gave the call
///       uint64 gasUsed;       // gas the call actually used
///       bool success;         // false for a revert or halt (out-of-gas)
///       bytes returnData;     // return (or revert) data; empty for a halt
///   }
///
/// The tail is a FLAT `abi_encode_params` of one array, not a wrapped tuple, so
/// `commitment.abi_encode()` is exactly the first 96 bytes and the tail decodes with
/// `abi.decode(tail, (CallResult[]))`.
///
/// ## Authenticating the journal: the commitment is NOT enough
///
/// `Steel.validateCommitment` validates only the 96-byte commitment — the *block* — against
/// `BLOCKHASH`. It says nothing about the bytes after it, and a journal arrives as calldata, so
/// an attacker can pair any recent block's public commitment with a fabricated tail claiming any
/// call returned anything. The **zkVM receipt** (`seal` + `imageId`) must authenticate the
/// journal bytes first:
///
///   receipt   ⇒ these journal bytes are the guest's output for `imageId`
///   commitment ⇒ that output's block is a real recent block on this chain
///
/// This library does not verify a receipt itself (backends differ: risc0 commits `sha256(journal)`,
/// Airbender commits `keccak256(journal)` as 8 words). The consumer passes a verified journal, or
/// uses [`CallProofVerifier`] below with its backend adapter.
library CallProof {
    /// One proven call outcome. Field order/types are the ABI contract with the Rust
    /// `steel_callproof::CallResult`.
    struct CallResult {
        address target;
        bytes32 callDataHash;
        uint64 gasLimit;
        uint64 gasUsed;
        bool success;
        bytes returnData;
    }

    /// A decoded call-proof journal: the block commitment and the proven call outcomes.
    struct Proof {
        Steel.Commitment commitment;
        CallResult[] calls;
    }

    /// 96-byte commitment; the tail head is the array's offset word.
    uint256 internal constant MIN_LENGTH = 96 + 32;

    error JournalTooShort(uint256 length);
    error TrailingData(uint256 expected, uint256 actual);

    /// @notice Decode a call-proof journal into its commitment and call outcomes.
    /// @dev Rejects trailing bytes: `abi.decode` ignores them, so an extended tail would be
    ///      silently truncated. A tail extension is a deliberate joint edit with the Rust side.
    function decode(bytes memory journal) internal pure returns (Proof memory p) {
        if (journal.length < MIN_LENGTH) revert JournalTooShort(journal.length);
        bytes memory head = new bytes(96);
        bytes memory tail = _tail(journal);
        assembly {
            mstore(add(head, 32), mload(add(journal, 32)))
            mstore(add(head, 64), mload(add(journal, 64)))
            mstore(add(head, 96), mload(add(journal, 96)))
        }
        (uint256 id, bytes32 digest, bytes32 configID) =
            abi.decode(head, (uint256, bytes32, bytes32));
        p.commitment = Steel.Commitment({id: id, digest: digest, configID: configID});
        p.calls = abi.decode(tail, (CallResult[]));
        uint256 expected = 96 + abi.encode(p.calls).length;
        if (journal.length != expected) revert TrailingData(expected, journal.length);
    }

    /// @dev Copies `journal[96:]` into a fresh `bytes`.
    function _tail(bytes memory journal) private pure returns (bytes memory tail) {
        uint256 len = journal.length - 96;
        assembly {
            tail := mload(0x40)
            mstore(tail, len)
            let src := add(add(journal, 32), 96)
            let dst := add(tail, 32)
            for { let i := 0 } lt(i, len) { i := add(i, 32) } {
                mstore(add(dst, i), mload(add(src, i)))
            }
            mstore(0x40, and(add(add(dst, len), 31), not(31)))
        }
    }

    /// @notice Find the first call to `target` whose calldata hashes to `callDataHash`.
    /// @return found whether such a call is proven, and its index in `p.calls`.
    function findCall(Proof memory p, address target, bytes32 callDataHash)
        internal
        pure
        returns (bool found, uint256 index)
    {
        for (uint256 i = 0; i < p.calls.length; i++) {
            if (p.calls[i].target == target && p.calls[i].callDataHash == callDataHash) {
                return (true, i);
            }
        }
        return (false, 0);
    }
}

/// @notice The receipt seam: prove that `journal` is exactly what a zkVM guest of `imageId`
///         committed. A backend adapter (risc0 / Ziren / Airbender / a wrapper) implements this.
interface ICallProofReceiptValidator {
    function verifyJournal(bytes32 imageId, bytes calldata journal, bytes calldata seal)
        external
        view
        returns (bool);
}

/// @title CallProofVerifier — check a call-proof journal and answer "did this call return that"
///        for a consumer contract.
/// @notice Both checks are required, receipt first (see [`CallProof`]): the receipt authenticates
///         the journal bytes, the commitment authenticates the block.
contract CallProofVerifier {
    using CallProof for CallProof.Proof;

    error InvalidJournalProof(bytes32 imageId);
    error InvalidCommitment(uint256 id, bytes32 digest);
    error UnknownChain(uint256 chainId);
    error CallNotProven(address target, bytes32 callDataHash);
    error CallFailed(address target, bytes returnData);
    error ReturnDataMismatch(address target, bytes32 expected, bytes32 actual);

    /// @notice The zkVM image ID whose receipts are accepted. Zero fails closed.
    bytes32 public immutable imageId;
    /// @notice Receipt verification that binds the journal's tail.
    ICallProofReceiptValidator public immutable receipts;

    constructor(ICallProofReceiptValidator receipts_, bytes32 imageId_) {
        receipts = receipts_;
        imageId = imageId_;
    }

    /// @notice Authenticate the journal (receipt, then commitment) and decode its call results.
    function verifiedJournal(bytes calldata journal, bytes calldata seal)
        public
        view
        returns (CallProof.Proof memory p)
    {
        if (imageId == bytes32(0) || !receipts.verifyJournal(imageId, journal, seal)) {
            revert InvalidJournalProof(imageId);
        }
        p = CallProof.decode(journal);
        // Steel.validateCommitment reverts for an out-of-window block or a wrong configID.
        if (!Steel.validateCommitment(p.commitment)) {
            revert InvalidCommitment(p.commitment.id, p.commitment.digest);
        }
    }

    /// @notice Does this journal prove that `target` called with `data` succeeded and returned
    ///         `returnData`? Reverts unless the call is present, succeeded, and the hash of the
    ///         return data matches.
    /// @return gasUsed the proven gas cost of the call (informational; the consumer's own gas is
    ///         only the receipt check, not this).
    function requireCallReturn(
        bytes calldata journal,
        bytes calldata seal,
        address target,
        bytes calldata data,
        bytes32 returnDataHash
    ) external view returns (uint64 gasUsed) {
        CallProof.Proof memory p = verifiedJournal(journal, seal);
        bytes32 callDataHash = keccak256(data);
        (bool found, uint256 index) = p.findCall(target, callDataHash);
        if (!found) revert CallNotProven(target, callDataHash);
        CallProof.CallResult memory c = p.calls[index];
        if (!c.success) revert CallFailed(target, c.returnData);
        bytes32 actual = keccak256(c.returnData);
        if (actual != returnDataHash) revert ReturnDataMismatch(target, returnDataHash, actual);
        return c.gasUsed;
    }

    /// @notice The single-call convenience: prove `data` on `target` returned `expectedReturn`
    ///         (compared by hash so arbitrary-size return data is supported).
    /// @dev Prefer this signature in consumers that only need one call; it hashes `data` and
    ///      `expectedReturn` once and otherwise matches [`requireCallReturn`].
    function requireCallReturnRaw(
        bytes calldata journal,
        bytes calldata seal,
        address target,
        bytes calldata data,
        bytes calldata expectedReturn
    ) external view returns (uint64 gasUsed) {
        CallProof.Proof memory p = verifiedJournal(journal, seal);
        bytes32 callDataHash = keccak256(data);
        (bool found, uint256 index) = p.findCall(target, callDataHash);
        if (!found) revert CallNotProven(target, callDataHash);
        CallProof.CallResult memory c = p.calls[index];
        if (!c.success) revert CallFailed(target, c.returnData);
        bytes32 actual = keccak256(c.returnData);
        bytes32 expected = keccak256(expectedReturn);
        if (actual != expected) revert ReturnDataMismatch(target, expected, actual);
        return c.gasUsed;
    }
}
