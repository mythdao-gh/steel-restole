// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IBoard — the slice of blohard's `Board` that BatchHard speaks.
/// @notice Vendored from `github.com/blohard/protocol` (`src/IBoard.sol`, MIT) with the *signatures*
///         unchanged; only the members BatchHard uses are declared here. `Board` is immutable and
///         ownerless and has no fees and no batching, which is why BatchHard is a separate
///         contract that calls it.
/// @dev Reference deployments (`deployments.json` in blohard/protocol):
///        Base         (8453)  Board 0xca3E637985f1866b92e56fCf82Bae7cbf479c7Bf
///        Base Sepolia (84532) Board 0xca3E637985f1866b92e56fCf82Bae7cbf479c7Bf
interface IBoard {
    /// @notice A message was stored.
    event Posted(
        address indexed author,
        uint64 indexed parentId,
        address indexed parentAuthor,
        uint64 id,
        bytes32 contentHash,
        address replyGate
    );

    /// @notice Post a message as `msg.sender`.
    function post(bytes32 contentHash, uint64 parentId, address replyGate, bytes calldata gateData)
        external
        returns (uint64 id);

    /// @notice Post a message on behalf of `author`, who signed it (EIP-712, domain
    ///         `("Board", "1")`). Anyone may submit; `msg.sender` pays gas and gains nothing else.
    /// @dev `gateData` is deliberately NOT covered by the signature.
    function postBySig(
        address author,
        bytes32 contentHash,
        uint64 parentId,
        address replyGate,
        uint256 nonce,
        uint256 deadline,
        bytes calldata sig,
        bytes calldata gateData
    ) external returns (uint64 id);

    /// @notice Check whether `replier` could reply to `parentId` now, with the same checks posting
    ///         makes. Reverts with the same errors as posting.
    function checkReply(uint64 parentId, address replier, bytes calldata gateData)
        external
        view
        returns (address gate);

    /// @notice A message's stored fields. Reverts with `MessageNotFound` for an unknown id.
    function getMessage(uint64 id)
        external
        view
        returns (address author, uint64 parentId, uint32 timestamp, bytes32 contentHash);

    /// @notice The id the next post will receive.
    function nextId() external view returns (uint64);

    /// @notice The EIP-712 domain separator signatures must be bound to.
    function DOMAIN_SEPARATOR() external view returns (bytes32);
}
