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

//! SP1 blob-git read guest: proves a `BlobGit` repo's ref table + anchor at a recent block
//! through the **prefetched** state oracle, and commits
//! `commitment.abi_encode() (96 bytes) || abi_encode_params(repoId, anchorRoot, refNames,
//! commits, blobHashes)`.
//!
//! Input to the guest, in order (`sp1_zkvm::io::read`):
//! 1. `BlobGitReadRequest` (chain_id, contract, repo_id, ref_names)
//! 2. `count: u32` + `count` × `read_vec()` — the prefetched oracle responses

use alloy_primitives::U256;
use steel_blobgit::{BlobGitRead, BlobGitReadRequest};
use steel_core::oracle::OracleBlockId;

fn main() {
    let request: BlobGitReadRequest = sp1_zkvm::io::read();
    let chain_spec = request.chain_spec().expect("unknown chain id").clone();
    let responses = steel_sp1_core::read_prefetched();

    // phase 1: recording, served from the prefetched responses.
    let mut oracle_env =
        steel_sp1_core::init_with_responses(chain_spec, OracleBlockId::Latest, responses)
            .expect("oracle init failed");
    let repo_id = U256::from_be_bytes(request.repo_id);
    let recorded = BlobGitRead::read(
        &mut oracle_env,
        request.contract,
        repo_id,
        &request.ref_names,
    )
    .expect("recording pass failed");

    // phase 2: validation, against the proofs carried by the Finalize response.
    let mut validated_env = oracle_env.finalize().expect("finalize failed");
    let validated = BlobGitRead::read(
        &mut validated_env,
        request.contract,
        repo_id,
        &request.ref_names,
    )
    .expect("validation pass failed");
    assert_eq!(
        recorded, validated,
        "recording/validation mismatch (proven state disagrees)"
    );

    let journal = validated.journal(validated_env.commitment());
    sp1_zkvm::io::commit_slice(&journal);
}

sp1_zkvm::entrypoint!(main);
