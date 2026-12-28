// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Initializable7201} from "governance/Initializable7201.sol";
import {IGovernanceAuthority} from "governance/IGovernanceAuthority.sol";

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
/// ## Governance: a core behind a MultiBeacon id (G-8)
///
/// This is a **core** (no owner, no in-core upgrade path). It is deployed behind a
/// `GovernedProxy` over the `MultiBeacon` set whose id `steel.BatchHard` (= id 0) points at it.
/// Upgrades are the beacon's governance structure's decision (e.g. a `FutarchyStructure` over
/// the executor, or a `Committee`), not an in-core `upgradeToAndCall`.
///
/// `setVerifier` is a **config** action and is *separate* from the beacon's structure: the core
/// stores an injected `authority` (`IGovernanceAuthority`) set at `initialize`, changeable only
/// by the authority itself, and `setVerifier` is allowed when
/// `authority.isAuthorized(address(this), msg.sender, msg.sig, msg.data)`. While no authority
/// has been handed over, a `bootstrapOwner` may configure it (and `setAuthority` hands the gate
/// to the governance object once). In production the authority is a governance object (a
/// `GovernanceExecutor` or a `Committee`), never a bootstrap EOA over `setVerifier`.
///
/// Per-instance config (`board`, `isVerifier`, `authority`, `bootstrapOwner`) lives in an
/// ERC-7201 namespaced slot, initialized atomically when the `GovernedProxy` is deployed.
contract BatchHard is Initializable7201, IBatchHard {
    /// @notice Per-proxy state. Used to be plain storage + constructor/immutables; the core is
    ///         shared by every proxy, so everything is namespaced.
    struct Layout {
        /// @notice The blohard Board this batch targets.
        address board;
        /// @notice Registered verifiers (address => allowed).
        mapping(address => bool) isVerifier;
        /// @notice Config gate: a governance authority. address(0) = bootstrap mode.
        address authority;
        /// @notice Bootstrap config owner: may configure only while authority == 0.
        address bootstrapOwner;
    }

    /// @notice ERC-7201 slot:
    ///         keccak256(abi.encode(uint256(keccak256("mythdao.batchhard.core.v1")) - 1)) & ~0xff
    bytes32 private constant CORE_SLOT = 0x4e97440554e11d78d429613568997b279ebeaf3e5e71b9a403792ee77b926f00;

    function _l() private pure returns (Layout storage l) {
        assembly ("memory-safe") {
            l.slot := CORE_SLOT
        }
    }

    error ZeroAddress();
    error AlreadyOwned();
    error BlobLengthMismatch(uint256 blobs, uint256 posts);
    error BlobHashMismatch(uint256 index, bytes32 declared, bytes32 actual);
    error NotOwner(address caller);

    /// @dev The shared core itself must never be initialized; only proxies are.
    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    // ---- reads -------------------------------------------------------------

    /// @notice The blohard Board this batch targets.
    function board() public view returns (address) {
        return _l().board;
    }

    /// @notice Registered verifiers (address => allowed).
    function isVerifier(address verifier) external view returns (bool) {
        return _l().isVerifier[verifier];
    }

    /// @notice The config gate (a governance authority; 0 while bootstrapping).
    function authority() external view returns (address) {
        return _l().authority;
    }

    /// @notice The bootstrap config owner (0 once the gate is handed to an authority).
    function owner() external view returns (address) {
        return _owner();
    }

    function _owner() internal view returns (address) {
        Layout storage l = _l();
        return l.authority == address(0) ? l.bootstrapOwner : address(0);
    }

    /// @notice The config gate: `bootstrapOwner` while no authority is set, then the authority
    ///         object (a governance object: executor or committee). The same seam shape the
    ///         other G-7/8 cores use.
    modifier onlyOwner() {
        Layout storage l = _l();
        address a = l.authority;
        if (a == address(0)) {
            if (msg.sender != l.bootstrapOwner) revert NotOwner(msg.sender);
        } else {
            (bool ok, bytes memory ret) = a.staticcall(
                abi.encodeCall(IGovernanceAuthority.isAuthorized, (address(this), msg.sender, msg.sig, msg.data))
            );
            if (!ok || ret.length < 32 || !abi.decode(ret, (bool))) revert NotOwner(msg.sender);
        }
        _;
    }

    // ---- initialize --------------------------------------------------------

    /// @notice Initialize the proxy: the Board, a first verifier, and the bootstrap config owner.
    /// @param board_    the blohard Board to submit to (non-zero)
    /// @param verifier_ an initial verifier to register (may be zero)
    /// @param owner_    the bootstrap config owner; **`address(0)` leaves no bootstrap owner**
    ///                  (nobody may configure until an authority is handed over, which then
    ///                  cannot happen — a never-configurable build)
    function initialize(address board_, address verifier_, address owner_) external onlyInit {
        if (board_ == address(0)) revert ZeroAddress();
        Layout storage l = _l();
        l.board = board_;
        l.bootstrapOwner = owner_;
        if (verifier_ != address(0)) l.isVerifier[verifier_] = true;
        emit BoardSet(board_);
        emit OwnershipSet(owner_);
        if (verifier_ != address(0)) emit VerifierSet(address(0), verifier_);
    }

    /// @notice Hand the config gate to a governance authority (bootstrap owner only, once).
    function setAuthority(address next) external {
        Layout storage l = _l();
        if (msg.sender != l.bootstrapOwner || l.authority != address(0) || next == address(0)) {
            revert NotOwner(msg.sender);
        }
        l.authority = next;
        emit AuthoritySet(next);
    }

    /// @notice Register (or remove) a verifier. Config-gated: the bootstrap owner during
    ///         bootstrap, then the governance authority. Never an unrestricted key after handover.
    function setVerifier(address verifier, bool allowed) external onlyOwner {
        _l().isVerifier[verifier] = allowed;
        emit VerifierSet(verifier, allowed ? verifier : address(0));
    }

    /// @dev The in-core upgrade path is gone: the implementation is the MultiBeacon's id
    ///      `steel.BatchHard`, swapped by the beacon's governance structure.

    // ---- the batch: verify -> submit -> forward ------------------------------

    /// @notice The batch: verify → submit → forward fees, all in this transaction.
    /// @param posts    the posts to land on the Board (each with its author's fee)
    /// @param proof    opaque proof bytes for the batch's verifier (empty for a direct verifier)
    /// @param verifier the verifier to use; must be registered (or address(0) for no verification)
    /// @param feeCap   the maximum per-post fee the submitter accepts
    /// @return ids         the Board ids assigned to the posts, in order
    /// @return totalFees   the sum of the fees forwarded to the submitter
    function postBatch(Post[] calldata posts, bytes calldata proof, address verifier, uint256 feeCap)
        external
        payable
        returns (uint64[] memory ids, uint256 totalFees)
    {
        return _postBatch(posts, proof, verifier, feeCap);
    }

    function _postBatch(Post[] calldata posts, bytes calldata proof, address verifier, uint256 feeCap)
        internal
        returns (uint64[] memory ids, uint256 totalFees)
    {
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
            if (!_l().isVerifier[verifier]) revert NoVerifier();
            Verdict memory verdict = IVerifier(verifier).verify(board(), abi.encode(posts), proof);
            if (!verdict.ok) revert BatchNotVerified(verifier);
        }

        // 2. submit every post to the Board
        ids = new uint64[](n);
        IBoard b = IBoard(board());
        for (uint256 i = 0; i < n; ++i) {
            Post calldata p = posts[i];
            ids[i] =
                b.postBySig(p.author, p.contentHash, p.parentId, p.replyGate, p.nonce, p.deadline, p.sig, p.gateData);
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
    event AuthoritySet(address authority);
}
