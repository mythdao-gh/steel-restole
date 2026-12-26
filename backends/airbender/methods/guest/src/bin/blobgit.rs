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

//! Airbender (RISC-V) blob-git read guest: proves a `BlobGit` repo's ref table + anchor at a
//! recent block through the state oracle (no host preflight).
//!
//! Airbender's provable public output is 8 words (32 bytes), so the journal
//! `commitment.abi_encode() (96) || abi_encode_params(repoId, anchorRoot, refNames, commits,
//! blobHashes)` is committed as `keccak256(journal)` in 8 little-endian words — the same binding
//! the backend's own `journal_words` uses.
//!
//! Input to the guest (`airbender::guest::read`): `BlobGitReadRequest`.
//!
//! Output: the 8 little-endian words of `keccak256(commitment.abi_encode() || read tail)`.

// `airbender::main` expands the real entry point; suppress the standard one.
#![no_main]

use alloy_primitives::U256;
use steel_core::oracle::OracleBlockId;
use steel_guest_test::{BlobGitRead, BlobGitReadRequest};

#[airbender::main]
fn main() -> [u32; 8] {
    let request: BlobGitReadRequest = airbender::guest::read().expect("failed to read request");
    let chain_spec = request.chain_spec().expect("unknown chain id").clone();

    // phase 1: recording. Every state access is served by the host as a raw value.
    let mut oracle_env =
        steel_airbender_core::init(chain_spec, OracleBlockId::Latest).expect("oracle init failed");
    let repo_id = U256::from_be_bytes(request.repo_id);
    let recorded = BlobGitRead::read(
        &mut oracle_env,
        request.contract,
        repo_id,
        &request.ref_names,
    )
    .expect("recording pass failed");

    // phase 2: validation. The host now hands over the proofs for exactly the served accesses.
    let mut env = oracle_env.finalize().expect("finalize failed");
    let validated = BlobGitRead::read(&mut env, request.contract, repo_id, &request.ref_names)
        .expect("validation pass failed");
    assert_eq!(
        recorded, validated,
        "recording/validation mismatch (proven state disagrees)"
    );
    let journal = validated.journal(env.commitment());

    // Airbender's output is 8 words: commit keccak256(journal), the journal binding
    let digest = alloy_primitives::keccak256(&journal);
    let mut words = [0u32; 8];
    for (i, word) in words.iter_mut().enumerate() {
        let start = i * 4;
        *word = u32::from_le_bytes([
            digest[start],
            digest[start + 1],
            digest[start + 2],
            digest[start + 3],
        ]);
    }
    words
}
