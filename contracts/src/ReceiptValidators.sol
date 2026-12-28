// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ICallProofReceiptValidator} from "./CallProof.sol";

/// @title Cross-verifier tooling: one `ICallProofReceiptValidator` per zkVM backend.
/// @notice A Steel journal is `commitment.abi_encode() || tail`. The *bytes* are the same for
///         every backend, but each VM commits a **different digest** of them:
///
/// | backend | public output |
/// | --- | --- |
/// | risc0 | `sha256(journal)` (the receipt's journal digest) |
/// | Ziren | `sha256(journal)` (public-values digest of the committed buffer) |
/// | SP1 | `sha256(journal)` (public-values digest) |
/// | Airbender | `keccak256(journal)` as 8 little-endian words |
///
/// These adapters are the per-backend half of the receipt seam that [`CallProofVerifier`],
/// [`LightClientAnchor`] and [`BatchHard`] consume. The consumer (a `CallProofVerifier`, the
/// `LightClientAnchor` registry, a [`ReceiptGate`]) takes the journal as **bytes** and asks the
/// adapter whether `seal` authenticates those bytes for the pinned `imageId` — so one consumer
/// deployment can be pointed at any backend's adapter without touching its own code, and two
/// backends can be accepted at once through the [`CompositeReceipts`] fan-in.
///
/// The adapters only wrap the *measured* verifier contract for each backend (the risc0
/// `IRiscZeroVerifier`, SP1's verifier, …); they hold no cryptographic logic of their own. A
/// zero verifier address fails closed.
interface IVerifyImageId {
    /// @notice Verify `seal` proves `journalDigest` for the program `imageId`.
    function verify(bytes calldata seal, bytes32 imageId, bytes32 journalDigest) external view;
}

/// @title Risc0ReceiptValidator — the risc0 `ICallProofReceiptValidator`.
/// @notice risc0 binds the journal digest `sha256(journal)`. The verifier is risc0's Groth16 /
///         Stark verifier (`IRiscZeroVerifier.verify(seal, imageId, sha256(journal))`, which
///         reverts on failure).
contract Risc0ReceiptValidator is ICallProofReceiptValidator {
    IVerifyImageId public immutable verifier;

    error ZeroVerifier();

    constructor(IVerifyImageId verifier_) {
        if (address(verifier_) == address(0)) revert ZeroVerifier();
        verifier = verifier_;
    }

    /// @inheritdoc ICallProofReceiptValidator
    /// @dev Zeros fail closed: a zero imageId or an invalid seal returns false (the underlying
    ///      verifier is called in a `view`; a revert is caught and reported as `false` so a
    ///      consumer's `require` does the failing).
    function verifyJournal(bytes32 imageId, bytes calldata journal, bytes calldata seal)
        external
        view
        returns (bool)
    {
        if (imageId == bytes32(0)) return false;
        bytes32 digest = sha256(journal);
        // `IVerifyImageId.verify` reverts on failure; catch it and return false.
        (bool ok,) = address(verifier).staticcall(
            abi.encodeCall(IVerifyImageId.verify, (seal, imageId, digest))
        );
        return ok;
    }
}

/// @title Sha256ReceiptValidator — the shared `sha256(journal)` adapter for Ziren / SP1 / any
///        other backend whose public output is `sha256(journal)`.
/// @notice The backend's own on-chain verifier takes a public-values digest; this adapter
///         computes `sha256(journal)` from the journal bytes and forwards to it, so a consumer
///         (which passes journal bytes) can use Ziren's or SP1's verifier the same way it uses
///         risc0's.
///
///         The concrete verifier is a separate contract implementing [`ISha256Verifier`]
///         (e.g. SP1's Groth16 verifier adapter, Ziren's compact-shrink terminal adapter).
interface ISha256Verifier {
    /// @notice Verify `seal` proves the public-values digest `digest` for the program `programId`.
    function verify(bytes32 programId, bytes32 digest, bytes calldata seal) external view returns (bool);
}

contract Sha256ReceiptValidator is ICallProofReceiptValidator {
    ISha256Verifier public immutable verifier;

    error ZeroVerifier();

    constructor(ISha256Verifier verifier_) {
        if (address(verifier_) == address(0)) revert ZeroVerifier();
        verifier = verifier_;
    }

    /// @inheritdoc ICallProofReceiptValidator
    function verifyJournal(bytes32 imageId, bytes calldata journal, bytes calldata seal)
        external
        view
        returns (bool)
    {
        if (imageId == bytes32(0)) return false;
        bytes32 digest = sha256(journal);
        (bool ok, bytes memory ret) = address(verifier).staticcall(
            abi.encodeCall(ISha256Verifier.verify, (imageId, digest, seal))
        );
        return ok && ret.length >= 32 && abi.decode(ret, (bool));
    }
}

/// @title AirbenderReceiptValidator — the `keccak256(journal)` adapter (Airbender's public output
///        is the 8 little-endian words of `keccak256(journal)`).
/// @notice Airbender commits `keccak256(journal)` as its public output; this adapter computes
///         the same digest from the journal bytes and asks the Airbender verifier.
interface IAirbenderVerifier {
    /// @notice Verify `seal` proves the public-output digest `digest` for `programId`.
    function verify(bytes32 programId, bytes32 digest, bytes calldata seal) external view returns (bool);
}

contract AirbenderReceiptValidator is ICallProofReceiptValidator {
    IAirbenderVerifier public immutable verifier;

    error ZeroVerifier();

    constructor(IAirbenderVerifier verifier_) {
        if (address(verifier_) == address(0)) revert ZeroVerifier();
        verifier = verifier_;
    }

    /// @inheritdoc ICallProofReceiptValidator
    function verifyJournal(bytes32 imageId, bytes calldata journal, bytes calldata seal)
        external
        view
        returns (bool)
    {
        if (imageId == bytes32(0)) return false;
        bytes32 digest = keccak256(journal);
        (bool ok, bytes memory ret) = address(verifier).staticcall(
            abi.encodeCall(IAirbenderVerifier.verify, (imageId, digest, seal))
        );
        return ok && ret.length >= 32 && abi.decode(ret, (bool));
    }
}

/// @title CompositeReceipts — accept a receipt from **any** of several backends.
/// @notice The cross-verifier: a consumer configured with this adapter accepts a journal + seal
///         if *any* configured backend adapter says the seal authenticates it. `imageId` is
///         interpreted per backend (`(bytes32 imageId, address adapter)` pairs), so a consumer can
///         accept both a risc0 receipt and a Ziren receipt for the same journal without knowing
///         which backend produced it. Each entry is tried in order; a revert in one adapter is
///         treated as "not this backend", not as an error.
contract CompositeReceipts is ICallProofReceiptValidator {
    struct Entry {
        address adapter;
        bytes32 imageId;
    }

    Entry[] internal _entries;

    event ValidatorAdded(address indexed adapter, bytes32 indexed imageId);
    event ValidatorRemoved(uint256 indexed index);

    error ZeroAdapter();
    error TooShort();

    constructor(Entry[] memory entries_) {
        for (uint256 i = 0; i < entries_.length; i++) {
            if (entries_[i].adapter == address(0)) revert ZeroAdapter();
            _entries.push(entries_[i]);
        }
    }

    /// @notice The number of configured backend adapters.
    function entryCount() external view returns (uint256) {
        return _entries.length;
    }

    /// @notice The configured adapter/imageId at `index`.
    function entryAt(uint256 index) external view returns (Entry memory) {
        return _entries[index];
    }

    /// @inheritdoc ICallProofReceiptValidator
    /// @dev Acceptor semantics: returns true iff some entry's adapter says the seal authenticates
    ///      `journal` for that entry's imageId. A revert from an adapter counts as false for that
    ///      entry (a malformed seal for one backend may be a valid seal for another).
    function verifyJournal(bytes32, bytes calldata journal, bytes calldata seal)
        external
        view
        returns (bool)
    {
        uint256 n = _entries.length;
        for (uint256 i = 0; i < n; i++) {
            Entry storage e = _entries[i];
            (bool ok, bytes memory ret) = e.adapter.staticcall(
                abi.encodeCall(
                    ICallProofReceiptValidator.verifyJournal, (e.imageId, journal, seal)
                )
            );
            if (ok && ret.length >= 32 && abi.decode(ret, (bool))) return true;
        }
        return false;
    }
}
