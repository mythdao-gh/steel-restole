// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Initializable} from "openzeppelin/contracts/proxy/utils/Initializable.sol";
import {UUPSUpgradeable} from "openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

import {IBoard} from "./IBoard.sol";
import {IBatchHard, IVerifier} from "./IBatchHard.sol";

/// @title BatchHard — one transaction verifies, submits and forwards fees for many blohard posts.
/// @notice blohard's `Board` is immutable, ownerless, fee-less and unbatched. BatchHard is a
///         **separate** contract that speaks `IBoard` (so it is not canonical unless blohard
///         canonicalizes the spinoff): it takes many signed posts, verifies the batch through a
///         pluggable seam, submits every post in the same transaction and forwards the fees.
///
/// ## One transaction, three steps
///
///   1. **verify**   — the batch's `IVerifier` answers yes/no about the posts (a zkVM call-proof, a
///                     direct non-ZK view call, or any other system answering the same question);
///   2. **submit**   — `IBoard.postBySig` for every post (anyone may submit a signed post; the
///                     board was built for relayers);
///   3. **forward**  — each author's `fee` is paid to the submitter (`msg.sender`), who is the one
///                     who paid the gas for the batch.
///
/// ## Pluggable
///
/// The verifier is an `IVerifier` (see `IBatchHard.sol`). A batch names the verifier it uses; the
/// owner may register more (`setVerifier`), until ownership is renounced.
///
/// ## Upgradeable, with an owner per implementation
///
/// This is a UUPS implementation (ERC-1967). Every implementation has an `owner` set at
/// `initialize`: the owner may upgrade (`upgradeToAndCall`), register verifiers, or renounce.
/// A **permissionless** build is initialized with `owner = address(0)`: it has no owner from the
/// moment it exists, so nobody can upgrade it, swap its verifier, or seize its funds — the
/// "permissionless builds renounce ownership on creation" rule, done by initialization rather than
/// a follow-up transaction. `BatchHardFactory` is the permissionless deployer for both flavours.
contract BatchHard is Initializable, UUPSUpgradeable, IBatchHard {
    /// @notice The blohard Board this batch targets.
    address public board;
    /// @notice Registered verifiers (id => allowed).
    mapping(address => bool) public isVerifier;
    /// @notice The upgrade authority. `address(0)` means renounced (permissionless build).
    address public owner;

    /// @notice Only the owner may call. A zero owner (permissionless build) means nobody may.
    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner(msg.sender);
        _;
    }

    /// @dev The implementation itself must never be initialized; only proxies are.
    constructor() {
        _disableInitializers();
    }

    /// @notice Initialize the proxy: the Board, a first verifier, and the owner.
    /// @param board_    the blohard Board to submit to (non-zero)
    /// @param verifier_ an initial verifier to register (may be zero)
    /// @param owner_    the upgrade authority; **`address(0)` makes this build permissionless**
    ///                  (no owner from creation: no upgrades, no verifier swaps)
    function initialize(address board_, address verifier_, address owner_) external initializer {
        if (board_ == address(0)) revert ZeroAddress();
        board = board_;
        owner = owner_;
        if (verifier_ != address(0)) isVerifier[verifier_] = true;
        emit BoardSet(board_);
        emit OwnershipSet(owner_);
        if (verifier_ != address(0)) emit VerifierSet(address(0), verifier_);
    }

    /// @notice Give up ownership permanently (only the owner may). After this, no upgrades and no
    ///         verifier changes are possible.
    function renounceOwnership() external onlyOwner {
        owner = address(0);
        emit OwnershipSet(address(0));
    }

    /// @notice Transfer ownership. A zero `newOwner` renounces.
    function transferOwnership(address newOwner) external onlyOwner {
        owner = newOwner;
        emit OwnershipSet(newOwner);
    }

    /// @notice Register (or remove) a verifier. Owner-only; impossible after renounce.
    function setVerifier(address verifier, bool allowed) external onlyOwner {
        isVerifier[verifier] = allowed;
        emit VerifierSet(verifier, allowed ? verifier : address(0));
    }

    /// @dev UUPS: only the owner may upgrade; a zero owner (permissionless build) can never.
    function _authorizeUpgrade(address) internal view override {
        if (msg.sender != owner) revert NotOwner(msg.sender);
    }

    /// @notice The batch: verify → submit → forward fees, all in this transaction.
    /// @param posts    the posts to land on the Board (each with its author's fee)
    /// @param proof    opaque proof bytes for the batch's verifier (empty for a direct verifier)
    /// @param verifier the verifier to use; must be registered (or address(0) for no verification)
    /// @param feeCap   the maximum per-post fee the submitter accepts
    /// @return ids         the Board ids assigned to the posts, in order
    /// @return totalFees   the sum of the fees forwarded to the submitter
    function postBatch(
        Post[] calldata posts,
        bytes calldata proof,
        address verifier,
        uint256 feeCap
    ) external payable returns (uint64[] memory ids, uint256 totalFees) {
        return _postBatch(posts, proof, verifier, feeCap);
    }

    function _postBatch(
        Post[] calldata posts,
        bytes calldata proof,
        address verifier,
        uint256 feeCap
    ) internal returns (uint64[] memory ids, uint256 totalFees) {
        uint256 n = posts.length;
        if (n == 0) revert EmptyBatch();

        // sum the fees and enforce the per-post cap before touching the Board
        for (uint256 i = 0; i < n; ++i) {
            if (posts[i].fee > feeCap) revert FeeTooHigh(i, posts[i].fee, feeCap);
            totalFees += posts[i].fee;
        }
        if (msg.value < totalFees) revert InsufficientFeeValue(msg.value, totalFees);

        // 1. verify — the pluggable seam
        if (verifier != address(0)) {
            if (!isVerifier[verifier]) revert NoVerifier();
            Verdict memory verdict = IVerifier(verifier).verify(board, abi.encode(posts), proof);
            if (!verdict.ok) revert BatchNotVerified(verifier);
        }

        // 2. submit every post to the Board
        ids = new uint64[](n);
        IBoard b = IBoard(board);
        for (uint256 i = 0; i < n; ++i) {
            Post calldata p = posts[i];
            ids[i] = b.postBySig(
                p.author,
                p.contentHash,
                p.parentId,
                p.replyGate,
                p.nonce,
                p.deadline,
                p.sig,
                p.gateData
            );
            emit PostLanded(p.author, ids[i], p.contentHash);
            if (p.fee != 0) emit FeeForwarded(p.author, msg.sender, p.fee);
        }

        // 3. forward the fees to the submitter who paid the gas, and refund any overpayment
        if (totalFees != 0) {
            (bool ok,) = msg.sender.call{value: totalFees}("");
            if (!ok) revert FeeTransferFailed(msg.sender, totalFees);
        }
        if (msg.value > totalFees) {
            uint256 refund = msg.value - totalFees;
            (bool ok,) = msg.sender.call{value: refund}("");
            if (!ok) revert FeeTransferFailed(msg.sender, refund);
        }

        emit BatchPosted(msg.sender, n, totalFees, verifier);
    }

    /// @notice The **blob** batch: like [`postBatch`] but each post may carry its content in an
    ///         EIP-4844 blob. `blobVersionedHash` on the post must equal `0x01 || sha256(blob)[1:]`
    ///         of the blob the submitter supplies, so the post's signed `contentHash` is tied to
    ///         that blob's data.
    /// @param blobs   the blob bytes, parallel to `posts` (empty for a non-blob post); a blob's
    ///                `versionedHash` is checked against the post's `blobVersionedHash`
    /// @param posts   the posts to land on the Board (each with its author's fee)
    /// @param proof   opaque proof bytes for the batch's verifier (empty for the direct verifier)
    /// @param verifier the verifier to use; must be registered (or address(0) for no verification)
    /// @param feeCap  the maximum per-post fee the submitter accepts
    /// @dev The blob check is done here (not by the Board, which has no blob concept): a blob post
    ///      whose `blobVersionedHash` does not match its blob reverts. The non-ZK path can check
    ///      the blob inline; the zkVM call-proof proves the same binding with a blob segment whose
    ///      hash is the versioned hash.
    function postBatchBlob(
        bytes[] calldata blobs,
        Post[] calldata posts,
        bytes calldata proof,
        address verifier,
        uint256 feeCap
    ) external payable returns (uint64[] memory ids, uint256 totalFees) {
        if (blobs.length != posts.length) revert BlobLengthMismatch(blobs.length, posts.length);
        // check each blob post's versioned hash matches the supplied blob
        for (uint256 i = 0; i < posts.length; i++) {
            bytes32 declared = posts[i].blobVersionedHash;
            if (declared != bytes32(0)) {
                bytes32 actual = _versionedHash(blobs[i]);
                if (actual != declared) revert BlobHashMismatch(i, declared, actual);
            }
        }
        // reuse the ordinary batch path for verify → submit → forward
        return _postBatch(posts, proof, verifier, feeCap);
    }

    function _versionedHash(bytes calldata blob) private pure returns (bytes32 h) {
        h = sha256(blob);
        h = (h & 0x00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff) | bytes32(uint256(0x01) << 248);
    }

    // ---- events / errors ----------------------------------------------------

    event BoardSet(address board);
    event OwnershipSet(address owner);

    error ZeroAddress();
    error AlreadyOwned();
    error BlobLengthMismatch(uint256 blobs, uint256 posts);
    error BlobHashMismatch(uint256 index, bytes32 declared, bytes32 actual);
    error NotOwner(address caller);
}
