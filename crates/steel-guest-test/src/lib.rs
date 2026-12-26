// Copyright 2026 RISC Zero, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Demo app logic shared across zkVM guest backends.
//!
//! The guest program calls `Value::val()` on a minimal hand-assembled contract (SLOAD of slot 0,
//! initialized to 42 at deployment), once against the recording oracle environment and once
//! against the validated environment; the backend then commits the 96-byte commitment journal.

use alloy_primitives::{Address, B256, U256, hex};
use alloy_sol_types::SolValue;
use steel_core::{SteelGuestEnv, ethereum::EthCallError};

/// The value stored in slot 0 by the constructor.
pub const DEMO_VALUE: u64 = 42;

/// Init bytecode of the demo `Value` contract (hand-assembled, FRONTIER-safe opcodes only).
///
/// Constructor: `sstore(0, 42)`, then CODECOPY the 10-byte runtime to memory and RETURN it.
/// Runtime: `return(sload(0))` — answers any call with the 32-byte value of storage slot 0.
pub const DEMO_CONTRACT_INIT: &[u8] =
    &hex!("602a600055600b6011600039600b6000f360005460005260206000f3");

alloy_sol_types::sol! {
    /// Minimal demo contract: returns `sload(0)`.
    #[derive(Debug, PartialEq, Eq)]
    contract Value {
        function val() external view returns (uint256);
    }
}

/// Runs the demo app against any guest environment and returns the `val()` result.
///
/// This function is executed twice per guest run: once on the recording oracle environment and
/// once on the validated environment; both runs must return identical values.
pub fn app<E: SteelGuestEnv>(env: &mut E, contract: Address) -> Result<U256, EthCallError> {
    env.call(contract, &Value::valCall {})
}

// --- conformance app -------------------------------------------------------

/// Sepolia USDT contract whose `balanceOf(0)` the checked-in conformance fixtures preflighted.
pub const SEPOLIA_USDT: alloy_primitives::Address =
    alloy_primitives::address!("aA8E23Fb1079EA71e0a56F48a2aA51851D8433D0");

alloy_sol_types::sol! {
    /// Minimal ERC-20 balance interface.
    #[derive(Debug, PartialEq, Eq)]
    interface IERC20 {
        function balanceOf(address account) external view returns (uint256);
    }
}

/// Conformance app: reads the storage-backed `balanceOf(0)` of the Sepolia USDT contract.
///
/// This is the call the checked-in offline fixtures were preflighted for, so the same
/// postcard-encoded `EthEvmInput` can drive every backend's conformance guest.
pub fn conformance_app<E: SteelGuestEnv>(env: &mut E) -> Result<U256, EthCallError> {
    env.call(
        SEPOLIA_USDT,
        &IERC20::balanceOfCall {
            account: Address::ZERO,
        },
    )
}

// --- blob-git registry read ------------------------------------------------

alloy_sol_types::sol! {
    /// The `BlobGit` read surface (see prawna's `contracts/src/BlobGit.sol`).
    ///
    /// `refs` is a `mapping(uint256 => mapping(bytes32 => bytes32))`; `refsBatch` reads N refs in
    /// one view call (one tx, one proof per touched account). `repoOf` returns the repo struct
    /// carrying the anchor root, and the `blob*Of` calls read the repo's blob-anchor surface.
    #[derive(Debug, PartialEq, Eq)]
    contract BlobGit {
        struct Repo {
            address owner;
            bytes32 anchorRoot;
            uint64 updatedAt;
            bool exists;
        }

        function refs(uint256 repoId, bytes32 refName) external view returns (bytes32);
        function refsBatch(uint256 repoId, bytes32[] names) external view returns (bytes32[] out);
        function repoOf(uint256 repoId) external view returns (Repo memory);
        function blobAnchorOf(uint256 repoId) external view returns (bytes32);
        function blobHashesOf(uint256 repoId) external view returns (bytes32[] memory);
        function blobLocationsOf(uint256 repoId) external view returns (uint256[] memory);
    }
}

/// The result of a blob-git public read: everything the on-chain verifier needs to check.
///
/// The guest commits [`BlobGitRead::journal`], whose first 96 bytes are the `Steel.sol`
/// `Commitment` and whose tail is the ABI-encoded read result. The commitment binds the *block*
/// only; the tail is what answers "did this proof say ref X is commit C".
///
/// # Authenticating the journal: the commitment is NOT enough
///
/// `Steel.validateCommitment` checks the 96-byte commitment against `BLOCKHASH` — the *block*.
/// It says nothing about the bytes after it, and a journal arrives as **calldata**, so an
/// attacker can pair any recent block's (public) commitment with a **fabricated tail**
/// claiming any repo/ref/anchor/commit. A verifier that does
/// `validateCommitment(journal[..96])` then `abi.decode(journal[96..])` is therefore
/// **forgeable** — the tail is attacker-supplied.
///
/// Both checks are required and complementary:
///
/// 1. **receipt** — the zkVM receipt (`seal` + `imageId`) proves a guest of that image
///    committed exactly these journal bytes. This is what authenticates the *journal*;
/// 2. **commitment** — the journal's block is real and in the EIP-2935 window.
///
/// Do the receipt check first, so a forged tail reverts before touching `BLOCKHASH`. Upstream
/// Steel's `examples/erc20-counter/contracts/src/Counter.sol` is the reference shape:
///
/// ```solidity
/// bytes32 journalHash = sha256(journalData);
/// VERIFIER.verify(seal, IMAGE_ID, journalHash);   // authenticates the journal bytes
/// require(Steel.validateCommitment(commitment), ...); // authenticates the block
/// ```
///
/// Note the journal is passed as **bytes**, not a digest: risc0 commits `sha256(journal)` while
/// Airbender commits `keccak256(journal)` as 8 words, so the digest computation belongs in the
/// per-backend adapter. A zero `imageId` must fail closed.
///
/// (This matters for any consumer of a journal that carries a tail, not just blob-git: the
/// commitment authenticates the block, never the journal bytes.)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobGitRead {
    /// The repo identifier (`uint256(keccak256(abi.encode(owner, bytes32(name))))`).
    pub repo_id: U256,
    /// The repo's anchor root (`sha256` of the canonical repo payload).
    pub anchor_root: Vec<u8>,
    /// The ref names that were queried, in the order the guest requested them.
    pub ref_names: Vec<[u8; 32]>,
    /// The commit each ref resolves to, in the same order as [`ref_names`].
    pub commits: Vec<[u8; 32]>,
    /// The repo's blob versioned hashes (`blobHashesOf`), the anchor's blob set.
    pub blob_hashes: Vec<[u8; 32]>,
}

impl BlobGitRead {
    /// Executes the read against any guest environment: one `refsBatch` view call for the ref
    /// table, plus the anchor's blob-hash list.
    ///
    /// Run it twice per guest run — once against the recording oracle environment and once
    /// against the validated environment — and assert the two results agree.
    pub fn read<E: SteelGuestEnv>(
        env: &mut E,
        contract: Address,
        repo_id: U256,
        ref_names: &[[u8; 32]],
    ) -> Result<Self, EthCallError> {
        let names: Vec<B256> = ref_names.iter().copied().map(B256::from).collect();
        let commits = env
            .call(
                contract,
                &BlobGit::refsBatchCall {
                    repoId: repo_id,
                    names: names.clone(),
                },
            )?
            .into_iter()
            .map(|c| c.0)
            .collect();
        let anchor_root = env
            .call(contract, &BlobGit::blobAnchorOfCall { repoId: repo_id })?
            .0;
        let blob_hashes = env
            .call(contract, &BlobGit::blobHashesOfCall { repoId: repo_id })?
            .into_iter()
            .map(|h| h.0)
            .collect();
        Ok(Self {
            repo_id,
            anchor_root: anchor_root.to_vec(),
            ref_names: ref_names.to_vec(),
            commits,
            blob_hashes,
        })
    }

    /// The ABI-encoded read tail: `(uint256 repoId, bytes32 anchorRoot, bytes32[] refNames,
    /// bytes32[] commits, bytes32[] blobHashes)`.
    ///
    /// Encoded with `abi_encode_params` (a flat parameter list, no outer offset word), so a
    /// Solidity consumer decodes it with
    /// `abi.decode(tail, (uint256, bytes32, bytes32[], bytes32[], bytes32[]))`.
    ///
    /// # Changing this layout is a joint edit
    ///
    /// A tail change is **not** a drop-in here: the on-chain verifier's decoder
    /// (`BlobGitVerifier`/`BlobGitJournal` in mythdao-gh/prawna) must be updated in the same
    /// change, and the test vector (`conformance/src/blobgit.rs`) bumped so both sides pin the
    /// new shape. That decoder does its own length check (`tail.length !=
    /// abi.encode(...).length` → `TrailingData`), so an appended field is rejected there. A
    /// consumer that merely calls `abi.decode` without that check would *not* reject it — see
    /// below.
    ///
    /// Be precise about *why*, because the intuitive claim is wrong. `abi.decode` on a flat
    /// tuple does **not** reject a longer payload — both Solidity's `abi.decode` and alloy's
    /// `SolValue::abi_decode_params` **ignore trailing bytes** (verified: appending a `uint64`
    /// to this tail still decodes as these five fields, and in Solidity `abi.decode` returns
    /// `ok=true`). So:
    ///
    /// - **appending** a field is silently ignored by an old consumer — no revert, no
    ///   misread, but the new field is never checked. Dangerous only if it was meant to be
    ///   binding (a consumer asking about it should get a refusal, not a silent zero — which
    ///   is why the on-chain decoder's length check matters);
    /// - **inserting** a field shifts the dynamic-array offsets, so the decode *reverts*
    ///   (`TypeCheckFail` / short data) — safe;
    /// - **reordering** fields of the same static type is silently *misread* (swapping
    ///   `repoId` and `anchorRoot` still decodes, with the values exchanged) — and note a
    ///   re-encode-and-compare does **not** catch this: a swapped pair round-trips
    ///   byte-identically (`abi.encode(decode(swapped)) == swapped`), so only the receipt (the
    ///   guest never committed that ordering) or a comparison against an externally derived
    ///   encoding (`expected_tail()` here) does;
    /// - **removing** a field, or shortening, fails the decode (`Overrun`).
    ///
    /// All four verified against both alloy's `abi_decode_params` and solc's `abi.decode`.
    ///
    /// In every case the *only* thing that authenticates the tail is the zkVM receipt — the
    /// commitment authenticates the block, never the journal bytes.
    ///
    /// The first 96 bytes (the `Steel.Commitment`) are the stable part — `Steel.sol`'s own
    /// ABI — and must never move.
    pub fn encode_tail(&self) -> Vec<u8> {
        let names: Vec<B256> = self.ref_names.iter().copied().map(B256::from).collect();
        let commits: Vec<B256> = self.commits.iter().copied().map(B256::from).collect();
        let hashes: Vec<B256> = self.blob_hashes.iter().copied().map(B256::from).collect();
        (
            self.repo_id,
            B256::from_slice(&self.anchor_root),
            names,
            commits,
            hashes,
        )
            .abi_encode_params()
    }

    /// Builds the full guest journal: the 96-byte `Steel.sol` commitment followed by
    /// [`BlobGitRead::encode_tail`].
    ///
    /// The first 96 bytes are exactly `commitment.abi_encode()`, so the on-chain verifier can
    /// slice them off and call `Steel.validateCommitment`. **That alone is not enough** — see
    /// the note on [`BlobGitRead`]: the journal bytes must also be authenticated by the zkVM
    /// receipt (`seal` + `imageId`) before the tail is trusted, or a caller can attach a
    /// fabricated tail to any real block's commitment.
    pub fn journal(&self, commitment: &steel_core::Commitment) -> Vec<u8> {
        let mut out = commitment.abi_encode();
        out.extend_from_slice(&self.encode_tail());
        out
    }
}

/// The request the host passes to a blob-git read guest.
///
/// The guest reads this (via the VM's native input channel), opens the oracle for `block`,
/// runs [`BlobGitRead::read`] against the recording environment and again against the validated
/// environment, and commits `commitment.abi_encode() || read.encode_tail()`.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BlobGitReadRequest {
    /// The chain the guest validates against (`EthChainSpec::from_chain_id`).
    pub chain_id: u64,
    /// The `BlobGit` contract address.
    pub contract: Address,
    /// The repo identifier (`uint256(keccak256(abi.encode(owner, bytes32(name))))`).
    pub repo_id: [u8; 32],
    /// The ref names to prove; keep this bounded (witness size grows with slots × trie depth).
    pub ref_names: Vec<[u8; 32]>,
}

impl BlobGitReadRequest {
    /// Resolves the request's chain spec.
    pub fn chain_spec(&self) -> Option<&'static steel_core::ethereum::EthChainSpec> {
        steel_core::ethereum::EthChainSpec::from_chain_id(self.chain_id)
    }
}
