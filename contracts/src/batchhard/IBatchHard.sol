// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IBatchHard — the batch-post types and the pluggable verification seam.
/// @notice BatchHard takes many blohard posts, verifies them, submits them to `Board` and forwards
///         their fees — all in one transaction. "Verify" is pluggable: a batch may be checked by a
///         zkVM call-proof (arbitrary gas, pinned block) or by the direct, non-ZK implementation
///         (an actual EVM view call). Both answer the same question, so BatchHard is written
///         against this interface, not against a proof system.
interface IBatchHard {
    /// @notice One post in a batch: the exact arguments of `Board.postBySig`, plus the fee the
    ///         author will pay the submitter for including it.
    struct Post {
        /// @notice The author the post belongs to (the `postBySig` author).
        address author;
        /// @notice keccak256 of the exact content bytes.
        bytes32 contentHash;
        /// @notice 0 for a top-level post, else an existing message id.
        uint64 parentId;
        /// @notice The gate for replies to this message (0 = author's default).
        address replyGate;
        /// @notice The author's nonce (unordered bitmap, as in `Board`).
        uint256 nonce;
        /// @notice The signature deadline.
        uint256 deadline;
        /// @notice The author's EIP-712 signature over the post.
        bytes sig;
        /// @notice Opaque data for the parent's gate (NOT covered by the signature).
        bytes gateData;
        /// @notice The fee the author pays the submitter for including this post, in wei.
        uint256 fee;
        /// @notice For a blob post: the EIP-4844 versioned hash (`0x01 || sha256(blob)[1:]`) of the
        ///         blob carrying the post's content. Zero for an ordinary post (content is off-chain
        ///         and only `contentHash` is in the journal).
        bytes32 blobVersionedHash;
    }

    /// @notice The outcome of verifying a batch.
    /// @dev `ok == false` means the batch was not established valid; the batch then reverts.
    struct Verdict {
        bool ok;
        /// @notice The verifier's own identifier of what it checked (e.g. an image id or a policy).
        bytes32 verifierId;
    }

    // ---- events -------------------------------------------------------------

    /// @notice A batch was submitted: every post in it landed on the Board in this transaction.
    event BatchPosted(address indexed submitter, uint256 count, uint256 totalFees, address verifier);

    /// @notice One post landed: `id` on `board` for `author`.
    event PostLanded(address indexed author, uint64 id, bytes32 contentHash);

    /// @notice A submitter was paid `fee` for including a post by `author`.
    event FeeForwarded(address indexed author, address indexed submitter, uint256 fee);

    /// @notice A batch's verifier was replaced (upgrade path).
    event VerifierSet(address indexed previous, address indexed next);

    // ---- errors -------------------------------------------------------------

    /// @notice The batch is empty.
    error EmptyBatch();
    /// @notice The verifier rejected the batch (or returned no verdict).
    error BatchNotVerified(address verifier);
    /// @notice `proof` was supplied but the named verifier is not registered.
    error NoVerifier();
    /// @notice A post's `fee` exceeded the batch's declared cap.
    error FeeTooHigh(uint256 index, uint256 fee, uint256 cap);
    /// @notice `msg.value` did not cover the fees the batch must forward.
    error InsufficientFeeValue(uint256 provided, uint256 required);
    /// @notice A fee transfer failed.
    error FeeTransferFailed(address to, uint256 amount);
}

/// @notice The pluggable verification seam.
/// @dev A verifier answers: "is this batch valid to submit?" Implementations MUST be `view`
///      (verification never writes state). A batch names the verifier it uses.
interface IVerifier {
    /// @param board   the Board the posts target
    /// @param posts   the batch's posts (ABI-encoded `Post[]`)
    /// @param proof   opaque proof bytes; the verifier decides what they mean
    function verify(address board, bytes calldata posts, bytes calldata proof)
        external
        view
        returns (IBatchHard.Verdict memory);
}
