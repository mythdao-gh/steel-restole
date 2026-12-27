// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Steel, ChainSpec, Encoding} from "./Steel.sol";
import {ICallProofReceiptValidator} from "./CallProof.sol";

/// @title LightClient — chained light-client commitments (Steel commitment version 3).
/// @notice A version-3 Steel commitment is a beacon block root attested by a **sync-committee
///         light-client chain** verified inside the proof, from a pinned **anchor** root. It is
///         not validated against `BLOCKHASH` (≤ 256 blocks) or the EIP-4788 beacon-roots
///         contract (≤ 8191 blocks), so it can reach *historical* state — the Taxis use case.
///
/// ## The trust root is the anchor
///
/// Only the anchor is trusted. The proof carries the chain from the anchor to the target root and
/// verifies each sync-committee signature in-guest and the linkage slots (`steel-core`'s
/// `lightclient::LightClientChain`). On-chain, the verifier checks:
///
///   1. the zkVM **receipt** authenticates the journal bytes (the `imageId` is the light-client
///      guest image),
///   2. the journal's first 96 bytes are a **version 3** commitment with the chain's configID,
///   3. its `digest` (the target beacon block root) equals the anchor the consumer or this
///      registry holds.
///
/// Because the in-guest code is the only thing that can produce a received journal, and it is that
/// code which verifies the sync-committee chain from the anchor, steps 1–3 together prove the
/// target root is attested by the anchored chain.
///
/// ## The registry
///
/// `LightClientAnchor` holds one anchor per chain (configID) and lets **anyone** advance it by
/// presenting a journal + receipt. The receipt is what prevents a caller from writing an arbitrary
/// digest: without a valid receipt the advance reverts.
contract LightClientAnchor {
    /// @notice The receipt seam (same as `CallProofVerifier`'s): prove a journal byte-for-byte.
    ICallProofReceiptValidator public immutable receipts;
    /// @notice The zkVM image ID of the light-client guest whose receipts are accepted. Zero fails
    ///         closed (no advance is possible).
    bytes32 public immutable imageId;

    /// @notice The current anchor (beacon block root) per chain configID.
    mapping(bytes32 configID => bytes32 anchor) public anchors;

    /// @notice The anchor for a chain was advanced.
    event AnchorAdvanced(bytes32 indexed configID, bytes32 previous, bytes32 next);

    /// @notice The chain's anchor was set for the first time (the pinned trust root).
    event AnchorSeeded(bytes32 indexed configID, bytes32 anchor);

    error NoAnchor(bytes32 configID);
    error ConfigIDMismatch(bytes32 expected, bytes32 actual);
    error AnchorUnchanged(bytes32 anchor);
    error InvalidReceipt(bytes32 imageId);
    error JournalTooShort(uint256 length);
    error NotLightClientCommitment(uint16 version);

    constructor(ICallProofReceiptValidator receipts_, bytes32 imageId_) {
        receipts = receipts_;
        imageId = imageId_;
    }

    /// @notice Seed the anchor for a chain. Permissionless but only the FIRST seed wins (a
    ///         consumer pins the value it expects and checks it after seeding); later changes must
    ///         go through `advance` with a valid receipt.
    function seed(bytes32 configID, bytes32 anchor) external {
        if (anchors[configID] != bytes32(0)) revert AnchorUnchanged(anchors[configID]);
        anchors[configID] = anchor;
        emit AnchorSeeded(configID, anchor);
    }

    /// @notice Advance a chain's anchor using a light-client journal + zkVM receipt.
    /// @dev The receipt must authenticate `journal` for `imageId`; `journal[0:96]` must be a
    ///      version-3 commitment for a chain that has an anchor. The digest (target beacon root)
    ///      becomes the new anchor — the in-guest light-client code verified it is reachable from
    ///      the previous anchor.
    function advance(bytes calldata journal, bytes calldata seal) external {
        if (imageId == bytes32(0) || !receipts.verifyJournal(imageId, journal, seal)) {
            revert InvalidReceipt(imageId);
        }
        if (journal.length < 96) revert JournalTooShort(journal.length);
        (uint256 id, bytes32 digest, bytes32 configID) =
            abi.decode(journal[0:96], (uint256, bytes32, bytes32));
        bytes32 current = anchors[configID];
        if (current == bytes32(0)) revert NoAnchor(configID);
        (uint240 claimID, uint16 version) = Encoding.decodeVersionedID(id);
        claimID;
        if (version != 3) revert NotLightClientCommitment(version);
        if (digest == current) revert AnchorUnchanged(current);
        anchors[configID] = digest;
        emit AnchorAdvanced(configID, current, digest);
    }

    /// @notice The current anchor for the current chain (a convenience).
    function anchor() external view returns (bytes32) {
        bytes32 a = anchors[ChainSpec.configID()];
        if (a == bytes32(0)) revert NoAnchor(ChainSpec.configID());
        return a;
    }

    /// @notice Validate a light-client commitment against this registry's anchor for the chain.
    function validate(Steel.Commitment calldata commitment) external view returns (bool) {
        bytes32 configID = commitment.configID;
        bytes32 current = anchors[configID];
        if (current == bytes32(0)) revert NoAnchor(configID);
        (uint240 claimID, uint16 version) = Encoding.decodeVersionedID(commitment.id);
        claimID;
        if (version != 3) revert NotLightClientCommitment(version);
        return commitment.digest == current;
    }
}
