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
///   struct Segment {
///       uint64 offset;        // byte offset within the calldata
///       uint64 length;        // byte length
///       bytes32 hash;         // keccak256 of the bytes, or the EIP-4844 versioned hash for a blob
///       bytes data;           // the shown bytes; EMPTY when the segment is kept in-proof
///       uint8 kind;           // 0 = calldata bytes, 1 = blob raw, 2 = blob gzip
///   }
///   struct CallResult {
///       address target;       // call target
///       bytes32 callDataHash; // keccak256(whole calldata)
///       uint64 callDataLength;
///       uint64 gasLimit;      // gas limit the guest gave the call
///       uint64 gasUsed;       // gas the call actually used
///       bool success;         // false for a revert or halt (out-of-gas)
///       bytes returnData;     // return (or revert) data; empty for a halt
///       Segment[] segments;   // ordered, contiguous partition of the calldata
///   }
///
/// The tail is a FLAT `abi_encode_params` of one array, not a wrapped tuple, so
/// `commitment.abi_encode()` is exactly the first 96 bytes and the tail decodes with
/// `abi.decode(tail, (CallResult[]))`.
///
/// ## Segmented calldata: show some segments, keep the rest in-proof
///
/// A call's calldata is often much larger than the part a consumer must see. ERC-1271 is the
/// motivating case: the consumer needs `isValidSignature(digest, signature)`'s head and the
/// magic return value, while the signature itself may be kilobytes (a WOTS+C signature, a nested
/// proof blob). So the guest partitions the calldata into **segments**: the spans the request
/// named are committed *with their bytes* (shown), and the gaps between them are committed *by
/// hash only* (kept in-proof).
///
/// A consumer can then require a call by a segment — "`signer` was called with a calldata whose
/// segment 0 is this head and returned the magic value" — without the signature ever reaching
/// calldata. One journal may carry many such calls, which **aggregates signatures**: one receipt
/// attests N verifications, each run in-proof at full size, while the chain pays for N heads.
///
/// Hiding a segment does not weaken the binding: the zkVM receipt authenticates the journal
/// (image ⇒ these exact segment hashes), and the guest is what splits the calldata and passes it
/// to the EVM, so a hidden segment's `hash` is the digest of the very bytes that were executed.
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
    /// One segment of a call's calldata: shown (`data` non-empty) or kept in-proof (`data`
    /// empty, `hash` only). Mirrors `steel_callproof::Segment`.
    struct Segment {
        uint64 offset;
        uint64 length;
        bytes32 hash;
        bytes data;
        uint8 kind; // 0 = calldata bytes, 1 = blob raw, 2 = blob gzip
    }

    /// One proven call outcome. Field order/types are the ABI contract with the Rust
    /// `steel_callproof::CallResult`.
    struct CallResult {
        address target;
        bytes32 callDataHash;
        uint64 callDataLength;
        uint64 gasLimit;
        uint64 gasUsed;
        bool success;
        bytes returnData;
        Segment[] segments;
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
    error SegmentNotContiguous(uint256 callIndex, uint256 segmentIndex, uint64 offset, uint64 expected);
    error SegmentEmpty(uint256 callIndex, uint256 segmentIndex);
    error SegmentLengthMismatch(uint256 callIndex, uint256 segmentIndex, uint256 declared, uint256 actual);
    error SegmentHashMismatch(uint256 callIndex, uint256 segmentIndex, bytes32 declared, bytes32 actual);
    error SegmentsLengthMismatch(uint256 callIndex, uint256 covered, uint64 callDataLength);
    error CallDataHashMismatch(uint256 callIndex, bytes32 declared, bytes32 actual);
    error UnknownSegmentKind(uint256 callIndex, uint256 segmentIndex, uint8 kind);

    /// @notice Decode a call-proof journal into its commitment and call outcomes, checking each
    ///         call's segment table.
    /// @dev Rejects trailing bytes: `abi.decode` ignores them, so an extended tail would be
    ///      silently truncated. A tail extension is a deliberate joint edit with the Rust side.
    ///      Also enforces the segment invariants: contiguous from 0, covering the whole calldata;
    ///      every shown segment's `data` matches its declared `length` and `hash`; and a
    ///      fully-shown call re-hashes to `callDataHash`.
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
        for (uint256 i = 0; i < p.calls.length; i++) {
            _validateCall(p.calls[i], i);
        }
    }

    /// @dev Enforces the segment invariants of one call (see [`decode`]).
    function _validateCall(CallResult memory c, uint256 callIndex) private pure {
        uint256 cursor;
        bool allShown = true;
        for (uint256 i = 0; i < c.segments.length; i++) {
            Segment memory s = c.segments[i];
            if (s.offset != cursor) {
                revert SegmentNotContiguous(callIndex, i, s.offset, uint64(cursor));
            }
            if (s.length == 0) revert SegmentEmpty(callIndex, i);
            if (s.kind > 2) revert UnknownSegmentKind(callIndex, i, s.kind);
            cursor += s.length;
            if (s.data.length == 0) {
                // kept in-proof: only the hash is committed
                allShown = false;
            } else {
                if (s.data.length != s.length) {
                    revert SegmentLengthMismatch(callIndex, i, s.length, s.data.length);
                }
                // a blob segment's hash is its EIP-4844 versioned hash (sha256), not keccak
                bytes32 actual = s.kind == 0 ? keccak256(s.data) : _versionedHash(s.data);
                if (actual != s.hash) {
                    revert SegmentHashMismatch(callIndex, i, s.hash, actual);
                }
            }
        }
        if (cursor != c.callDataLength) {
            revert SegmentsLengthMismatch(callIndex, cursor, c.callDataLength);
        }
        // when nothing is hidden, the concatenation must be the whole calldata
        if (allShown) {
            bytes32 actual = keccak256(_concat(c));
            if (actual != c.callDataHash) {
                revert CallDataHashMismatch(callIndex, c.callDataHash, actual);
            }
        }
    }

    /// @dev EIP-4844 versioned hash: `0x01 || sha256(blob)[1:]`.
    function _versionedHash(bytes memory blob) private pure returns (bytes32 h) {
        h = sha256(blob);
        h = (h & 0x00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) | bytes32(uint256(0x01) << 248);
    }

    /// @dev Concatenates a call's shown segments into one buffer (used only for the fully-shown
    ///      re-hash).
    function _concat(CallResult memory c) private pure returns (bytes memory out) {
        uint256 total;
        for (uint256 i = 0; i < c.segments.length; i++) {
            total += c.segments[i].data.length;
        }
        out = new bytes(total);
        uint256 written;
        for (uint256 i = 0; i < c.segments.length; i++) {
            bytes memory d = c.segments[i].data;
            uint256 len = d.length;
            assembly {
                let src := add(d, 32)
                let dst := add(add(out, 32), written)
                for { let j := 0 } lt(j, len) { j := add(j, 32) } {
                    mstore(add(dst, j), mload(add(src, j)))
                }
            }
            written += len;
        }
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

    /// @notice Find the first call to `target` whose segment `segmentIndex` hashes to
    ///         `segmentHash`. Works whether the segment is shown or kept in-proof — both commit
    ///         the hash.
    /// @return found whether such a call is proven, and its index in `p.calls`.
    function findSegmentCall(Proof memory p, address target, uint256 segmentIndex, bytes32 segmentHash)
        internal
        pure
        returns (bool found, uint256 index)
    {
        for (uint256 i = 0; i < p.calls.length; i++) {
            if (p.calls[i].target != target) continue;
            if (segmentIndex >= p.calls[i].segments.length) continue;
            if (p.calls[i].segments[segmentIndex].hash == segmentHash) return (true, i);
        }
        return (false, 0);
    }

    /// @notice The shown bytes of a call's segment, or empty when it is kept in-proof.
    function segmentData(Proof memory p, uint256 callIndex, uint256 segmentIndex)
        internal
        pure
        returns (bytes memory)
    {
        return p.calls[callIndex].segments[segmentIndex].data;
    }

    /// @notice How many segments a call has.
    function segmentCount(Proof memory p, uint256 callIndex) internal pure returns (uint256) {
        return p.calls[callIndex].segments.length;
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

/// @notice One call a consumer asks a call-proof seam about: who to call, with what data, and the
///         gas limit the call (or proof) is allowed to use.
struct CallQuery {
    address target;
    bytes data;
    uint64 gasLimit;
}

/// @notice The call-proof seam: "`q` was called and returned `returnData`". Two implementations:
///         [`CallProofVerifier`] (zkVM proof + Steel commitment, arbitrary gas, pinned block) and
///         [`CallProofDirect`] (a real EVM view call -- non-ZK, current block, caller's gas).
///         A consumer can swap one for the other without changing its own code.
interface ICallProof {
    /// @param q              the call the consumer cares about
    /// @param expectedReturn the expected return bytes (compared by keccak256)
    /// @param proof          opaque proof bytes; empty for the direct (non-ZK) implementation,
    ///                       `abi.encode(journal, seal)` for the zkVM one
    /// @return gasUsed       the gas the call used (informational)
    function requireQueryReturnRaw(
        CallQuery calldata q,
        bytes calldata expectedReturn,
        bytes calldata proof
    ) external view returns (uint64 gasUsed);

    /// @notice "`q` was called and SUCCEEDED", whatever it returned. For calls whose return value
    ///         is not known ahead of time (e.g. blohard's `Board.checkReply`, which returns the
    ///         gate that admitted the reply).
    function requireQuerySuccess(CallQuery calldata q, bytes calldata proof)
        external
        view
        returns (uint64 gasUsed);
}

/// @title CallProofDirect -- the **non-ZK** implementation of the call-proof seam.
/// @notice Proves `call(target, data, gasLimit) -> success/returnData` by making the call
///         directly: an actual `staticcall` inside the EVM, at the current block, bounded by the
///         caller's own gas. No zkVM, no commitment, no receipt -- the call *is* the proof.
/// @dev This is the cheap, always-available mode. The zkVM path ([`CallProofVerifier`]) exists
///      for the two things this cannot do: run a call with more gas than the caller's transaction
///      has, and pin the answer to an older block. `staticcall` is the honest primitive for the
///      utility's contract (view calls, no state carryover), so a state-mutating target simply
///      fails and is reported as a failed outcome, exactly as a reverting view call would be.
contract CallProofDirect is ICallProof {
    error CallFailed(address target, bytes returnData);
    error ReturnDataMismatch(address target, bytes32 expected, bytes32 actual);

    /// @inheritdoc ICallProof
    /// @dev Executes `q.target.staticcall{gas: q.gasLimit}(q.data)` and reverts unless it succeeded
    ///      and its return data hashes to `keccak256(expectedReturn)`. Reverts (rather than
    ///      returning a bool) so a consumer cannot forget to check the answer, matching
    ///      [`CallProofVerifier.requireCallReturnRaw`].
    function requireQueryReturnRaw(
        CallQuery calldata q,
        bytes calldata expectedReturn,
        bytes calldata proof
    ) external view returns (uint64 gasUsed) {
        // the direct implementation needs no proof; refuse a non-empty one so a caller cannot
        // accidentally think a proof was checked
        if (proof.length != 0) revert UnexpectedProof();
        return directReturn(q.target, q.data, q.gasLimit, expectedReturn);
    }

    error UnexpectedProof();

    /// @inheritdoc ICallProof
    /// @dev Direct staticcall: succeeds if the call succeeded, whatever it returned.
    function requireQuerySuccess(CallQuery calldata q, bytes calldata proof)
        external
        view
        returns (uint64 gasUsed)
    {
        if (proof.length != 0) revert UnexpectedProof();
        uint256 before = gasleft();
        (bool ok, bytes memory ret) = q.target.staticcall{gas: q.gasLimit}(q.data);
        gasUsed = uint64(before - gasleft());
        if (!ok) revert CallFailed(q.target, ret);
    }

    /// @notice The library-level direct call: `target.staticcall{gas: gasLimit}(data)`, reverting
    ///         unless it succeeded and returned `expectedReturn` (compared by hash).
    /// @return gasUsed gas consumed by the call (the `gasleft()` delta around `staticcall`).
    function directReturn(address target, bytes memory data, uint64 gasLimit, bytes memory expectedReturn)
        internal
        view
        returns (uint64 gasUsed)
    {
        uint256 before = gasleft();
        (bool ok, bytes memory ret) = target.staticcall{gas: gasLimit}(data);
        gasUsed = uint64(before - gasleft());
        if (!ok) revert CallFailed(target, ret);
        bytes32 actual = keccak256(ret);
        bytes32 expected = keccak256(expectedReturn);
        if (actual != expected) revert ReturnDataMismatch(target, expected, actual);
    }

    /// @notice The raw outcome of a direct call, for callers that want to branch on success rather
    ///         than revert. No revert on failure or mismatch.
    function directOutcome(address target, bytes memory data, uint64 gasLimit)
        internal
        view
        returns (bool success, bytes memory returnData, uint64 gasUsed)
    {
        uint256 before = gasleft();
        (success, returnData) = target.staticcall{gas: gasLimit}(data);
        gasUsed = uint64(before - gasleft());
    }
}

/// @title CallProofVerifier — check a call-proof journal and answer "did this call return that"
///        for a consumer contract.
/// @notice Both checks are required, receipt first (see [`CallProof`]): the receipt authenticates
///         the journal bytes, the commitment authenticates the block.
contract CallProofVerifier is ICallProof {
    using CallProof for CallProof.Proof;

    error InvalidJournalProof(bytes32 imageId);
    error InvalidCommitment(uint256 id, bytes32 digest);
    error CallNotProven(address target, bytes32 callDataHash);
    error SegmentCallNotProven(address target, uint256 segmentIndex, bytes32 segmentHash);
    error CallFailed(address target, bytes returnData);
    error ReturnDataMismatch(address target, bytes32 expected, bytes32 actual);
    error SegmentNotShown(address target, uint256 segmentIndex);

    /// @notice The zkVM image ID whose receipts are accepted. Zero fails closed.
    bytes32 public immutable imageId;
    /// @notice Receipt verification that binds the journal's tail.
    ICallProofReceiptValidator public immutable receipts;

    constructor(ICallProofReceiptValidator receipts_, bytes32 imageId_) {
        receipts = receipts_;
        imageId = imageId_;
    }

    /// @notice Authenticate the journal (receipt, then commitment) and decode its call results.
    /// @dev Consumers that check several calls against one journal should call this once and use
    ///      the [`CallProof`] library helpers, rather than paying for the receipt per call.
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
        return _requireCallReturn(p, target, keccak256(data), returnDataHash);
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
        return _requireCallReturn(p, target, keccak256(data), keccak256(expectedReturn));
    }

    /// @inheritdoc ICallProof
    /// @dev The zkVM implementation's `proof` is `abi.encode(bytes journal, bytes seal)`. It
    ///      authenticates the journal (receipt first), decodes it, and then checks the query
    ///      against the proven call results — the same checks as [`requireCallReturnRaw`], with
    ///      the journal/seal travelling inside the opaque proof so a consumer can treat both
    ///      implementations identically.
    function requireQueryReturnRaw(
        CallQuery calldata q,
        bytes calldata expectedReturn,
        bytes calldata proof
    ) external view returns (uint64 gasUsed) {
        (bytes calldata journal, bytes calldata seal) = _decodeProof(proof);
        CallProof.Proof memory p = verifiedJournal(journal, seal);
        return _requireCallReturn(p, q.target, keccak256(q.data), keccak256(expectedReturn));
    }

    /// @dev Split `abi.encode(journal, seal)` into its two calldata slices (no memory copy: the
    ///      receipt validator and the commitment check both take calldata).
    function _decodeProof(bytes calldata proof)
        private
        pure
        returns (bytes calldata journal, bytes calldata seal)
    {
        if (proof.length == 0) revert EmptyProof();
        // the ABI head is two offset words; slice each byte string in place
        (uint256 jo, uint256 so) = abi.decode(proof[0:64], (uint256, uint256));
        uint256 jl = _lengthAt(proof, jo);
        journal = proof[jo + 32:jo + 32 + jl];
        uint256 sl = _lengthAt(proof, so);
        seal = proof[so + 32:so + 32 + sl];
    }

    /// @dev The length word of a `bytes` written at `offset` within `buf`.
    function _lengthAt(bytes calldata buf, uint256 offset) private pure returns (uint256 len) {
        len = abi.decode(buf[offset:offset + 32], (uint256));
    }

    /// @inheritdoc ICallProof
    /// @dev The zkVM side: the journal must prove the query succeeded (any return value).
    function requireQuerySuccess(CallQuery calldata q, bytes calldata proof)
        external
        view
        returns (uint64 gasUsed)
    {
        (bytes calldata journal, bytes calldata seal) = _decodeProof(proof);
        CallProof.Proof memory p = verifiedJournal(journal, seal);
        return _requireCallSuccess(p, q.target, keccak256(q.data));
    }

    /// @dev Library-level "this call succeeded" check.
    function _requireCallSuccess(CallProof.Proof memory p, address target, bytes32 callDataHash)
        internal
        pure
        returns (uint64 gasUsed)
    {
        (bool found, uint256 index) = p.findCall(target, callDataHash);
        if (!found) revert CallNotProven(target, callDataHash);
        CallProof.CallResult memory c = p.calls[index];
        if (!c.success) revert CallFailed(target, c.returnData);
        return c.gasUsed;
    }

    error EmptyProof();

    /// @notice Does this journal prove that `target` was called with calldata whose segment
    ///         `segmentIndex` hashes to `segmentHash`, that the call succeeded, and that it
    ///         returned `returnDataHash`?
    /// @dev This is the **segmented** requirement: the segment may be shown or kept in-proof —
    ///      the hash binds either way. Use it for ERC-1271 style calls where the calldata head
    ///      (selector + digest) is a segment and the signature is a hidden one.
    function requireSegmentReturn(
        bytes calldata journal,
        bytes calldata seal,
        address target,
        uint256 segmentIndex,
        bytes32 segmentHash,
        bytes32 returnDataHash
    ) external view returns (uint64 gasUsed) {
        CallProof.Proof memory p = verifiedJournal(journal, seal);
        return _requireSegmentReturn(p, target, segmentIndex, segmentHash, returnDataHash);
    }

    /// @notice Like [`requireSegmentReturn`], but the segment must be **shown** and equal to
    ///         `expectedSegment`.
    /// @dev Convenience for the ERC-1271 head: pass the expected `abi.encodeWithSelector(...)`
    ///      bytes; the verifier checks the shown data against them (by hash + length).
    function requireShownSegmentReturn(
        bytes calldata journal,
        bytes calldata seal,
        address target,
        uint256 segmentIndex,
        bytes calldata expectedSegment,
        bytes32 returnDataHash
    ) external view returns (uint64 gasUsed) {
        CallProof.Proof memory p = verifiedJournal(journal, seal);
        bytes32 segmentHash = keccak256(expectedSegment);
        uint64 used = _requireSegmentReturn(p, target, segmentIndex, segmentHash, returnDataHash);
        (bool found, uint256 callIndex) =
            p.findSegmentCall(target, segmentIndex, segmentHash);
        if (!found) revert SegmentCallNotProven(target, segmentIndex, segmentHash);
        bytes memory shown = p.segmentData(callIndex, segmentIndex);
        if (shown.length == 0) revert SegmentNotShown(target, segmentIndex);
        // the segment hash matched; a shown segment's data is checked by `decode` to hash to it
        if (keccak256(shown) != segmentHash) revert SegmentNotShown(target, segmentIndex);
        return used;
    }

    /// @dev The library-level segment requirement, for consumers that verify one journal once and
    ///      then check many calls (`CallProofVerifier.verifiedJournal` + this).
    function _requireSegmentReturn(
        CallProof.Proof memory p,
        address target,
        uint256 segmentIndex,
        bytes32 segmentHash,
        bytes32 returnDataHash
    ) internal pure returns (uint64 gasUsed) {
        (bool found, uint256 callIndex) = p.findSegmentCall(target, segmentIndex, segmentHash);
        if (!found) revert SegmentCallNotProven(target, segmentIndex, segmentHash);
        CallProof.CallResult memory c = p.calls[callIndex];
        if (!c.success) revert CallFailed(target, c.returnData);
        bytes32 actual = keccak256(c.returnData);
        if (actual != returnDataHash) {
            revert ReturnDataMismatch(target, returnDataHash, actual);
        }
        return c.gasUsed;
    }

    function _requireCallReturn(
        CallProof.Proof memory p,
        address target,
        bytes32 callDataHash,
        bytes32 returnDataHash
    ) internal pure returns (uint64 gasUsed) {
        (bool found, uint256 index) = p.findCall(target, callDataHash);
        if (!found) revert CallNotProven(target, callDataHash);
        CallProof.CallResult memory c = p.calls[index];
        if (!c.success) revert CallFailed(target, c.returnData);
        bytes32 actual = keccak256(c.returnData);
        if (actual != returnDataHash) revert ReturnDataMismatch(target, returnDataHash, actual);
        return c.gasUsed;
    }

    /// @notice **Batch requirement**: authenticate the journal once, then check many expected
    ///         call outcomes against it. This is the Solidity side of a *template batch* — one
    ///         receipt, N checks, instead of paying to verify the receipt for each call.
    /// @param journal      the call-proof journal
    /// @param seal         the zkVM receipt
    /// @param targets      expected call targets
    /// @param callDataHashes `keccak256(calldata)` for each expected call
    /// @param returnDataHashes `keccak256(expected return)` for each expected call
    /// @return gasUsedSum  the sum of the proven gas costs of the matched calls
    /// @dev All three arrays must have the same length. Use this in a consumer contract that
    ///      checks a batch of calls (e.g. a template expansion) against one proof.
    function requireCallsReturn(
        bytes calldata journal,
        bytes calldata seal,
        address[] calldata targets,
        bytes32[] calldata callDataHashes,
        bytes32[] calldata returnDataHashes
    ) external view returns (uint64 gasUsedSum) {
        if (
            targets.length != callDataHashes.length
                || targets.length != returnDataHashes.length
        ) revert ArrayLengthMismatch();
        CallProof.Proof memory p = verifiedJournal(journal, seal);
        for (uint256 i = 0; i < targets.length; i++) {
            gasUsedSum += _requireCallReturn(
                p, targets[i], callDataHashes[i], returnDataHashes[i]
            );
        }
    }

    error ArrayLengthMismatch();
}
