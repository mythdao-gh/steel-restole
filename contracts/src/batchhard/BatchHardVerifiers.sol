// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IBatchHard, IVerifier} from "./IBatchHard.sol";
import {CallQuery, ICallProof} from "../CallProof.sol";

/// @notice A batch policy: a view-only contract answering whether `posts` may be submitted to
///         `board`. Both verifiers below ask the same policy question — one directly, one by
///         proving the call's answer.
interface IBatchPolicy {
    function check(address board, bytes calldata posts) external view returns (bool);
}

/// @title DirectVerifier — the non-ZK batch verifier.
/// @notice Answers the batch question by making the batch's policy **view call directly in the
///         EVM** (`staticcall`), through the non-ZK call-proof implementation (`ICallProof` =
///         `CallProofDirect`). No zkVM, no commitment, no receipt.
/// @dev The view call is the same one blohard's `Board` makes when posting: for a policy that
///      checks each post's reply gate, it calls `Board.checkReply(parentId, author, gateData)`.
///      That is exactly the "expensive signature verification" the call-proof utility exists for:
///      the direct verifier pays for it inside this transaction, while a zkVM verifier proves the
///      same call's answer with arbitrary gas and pins it to a block.
contract DirectVerifier is IVerifier {
    /// @notice The policy whose `check` this verifier asks.
    address public immutable policy;
    /// @notice The non-ZK call-proof implementation used to make the view call.
    ICallProof public immutable callProof;

    constructor(address policy_, ICallProof callProof_) {
        policy = policy_;
        callProof = callProof_;
    }

    /// @inheritdoc IVerifier
    /// @dev `proof` must be empty: the direct path needs no proof.
    function verify(address board, bytes calldata posts, bytes calldata proof)
        external
        view
        returns (IBatchHard.Verdict memory)
    {
        if (proof.length != 0) revert ProofNotExpected();
        if (policy == address(0)) revert NoPolicy();
        bytes memory data = abi.encodeWithSelector(IBatchPolicy.check.selector, board, posts);
        // the direct (non-ZK) call-proof: a real staticcall, reverting on a failed call
        uint64 gasUsed;
        try callProof.requireQuerySuccess(
            CallQuery({target: policy, data: data, gasLimit: uint64(gasleft() - 10_000)}), ""
        ) returns (uint64 used) {
            gasUsed = used;
        } catch {
            return IBatchHard.Verdict({ok: false, verifierId: bytes32(0)});
        }
        // the call succeeded; read its answer with a plain view call
        (bool ok, bytes memory ret) = policy.staticcall(data);
        bool allowed = ok && ret.length >= 32 && abi.decode(ret, (bool));
        return IBatchHard.Verdict({
            ok: allowed,
            verifierId: keccak256(abi.encode("direct", policy, gasUsed))
        });
    }

    error ProofNotExpected();
    error NoPolicy();
}

/// @title ZkVerifier — the zkVM batch verifier.
/// @notice Answers the batch question from a **call-proof** (the `steel-callproof` utility): the
///         journal proves the policy view call's outcome (its answer, in `returnData`), with an
///         arbitrary gas limit and pinned to a block.
/// @dev `proof` is `abi.encode(journal, seal)` — the same opaque proof the call-proof seam uses.
///      The verifier requires the policy call to have succeeded and, if `expectedAnswer` is set,
///      that its return data hashes to it; a policy whose answer is a bool has a fixed two-word
///      return encoding, so `expectedAnswer` is usually `abi.encode(true)`.
contract ZkVerifier is IVerifier {
    /// @notice The policy whose `check` the call-proof proves.
    address public immutable policy;
    /// @notice The call-proof seam (zkVM implementation: `CallProofVerifier`).
    ICallProof public immutable callProof;
    /// @notice The expected answer bytes; empty means "any successful answer".
    bytes public expectedAnswer;

    constructor(address policy_, ICallProof callProof_, bytes memory expectedAnswer_) {
        policy = policy_;
        callProof = callProof_;
        expectedAnswer = expectedAnswer_;
    }

    /// @inheritdoc IVerifier
    function verify(address board, bytes calldata posts, bytes calldata proof)
        external
        view
        returns (IBatchHard.Verdict memory)
    {
        bytes memory data = abi.encodeWithSelector(IBatchPolicy.check.selector, board, posts);
        CallQuery memory q = CallQuery({target: policy, data: data, gasLimit: type(uint64).max});
        uint64 used;
        if (expectedAnswer.length == 0) {
            used = callProof.requireQuerySuccess(q, proof);
        } else {
            used = callProof.requireQueryReturnRaw(q, expectedAnswer, proof);
        }
        return IBatchHard.Verdict({
            ok: true,
            verifierId: keccak256(abi.encode("zk", policy, used))
        });
    }
}
