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

//! risc0 blob-git read guest: proves a `BlobGit` repo's ref table + anchor at a recent block.
//!
//! The guest fetches chain state through the state oracle (no host preflight): it opens the
//! oracle, runs the read against the recording environment, finalizes it into the validated
//! environment, re-runs the read, and commits
//! `commitment.abi_encode() (96 bytes) || abi_encode_params(repoId, anchorRoot, refNames,
//! commits, blobHashes)`.
//!
//! The first 96 bytes are the `Steel.sol` journal (the block commitment). The tail is the answer
//! the consumer contract decodes and asserts — the commitment binds the block, not the refs.
//!
//! Input to the guest (`env::read`): `BlobGitReadRequest` (contract, repoId, refNames).
//!
//! Journal: the 96-byte commitment followed by the ABI-encoded read tail.

// `entry!(main)` defines the real entry point; suppress the standard one.
#![no_main]

use alloy_primitives::U256;
use steel_core::oracle::OracleBlockId;
use steel_guest_test::{BlobGitRead, BlobGitReadRequest};

fn main() {
    let request: BlobGitReadRequest = risc0_zkvm::guest::env::read();
    let chain_spec = request
        .chain_spec()
        .expect("unknown chain id")
        .clone();

    // phase 1: recording. Every state access is served by the host as a raw value.
    let mut oracle_env = steel_risc0_core::init(chain_spec, OracleBlockId::Latest)
        .expect("oracle init failed");
    let repo_id = U256::from_be_bytes(request.repo_id);
    let recorded = BlobGitRead::read(
        &mut oracle_env,
        request.contract,
        repo_id,
        &request.ref_names,
    )
    .expect("recording pass failed");

    // phase 2: validation. The host now hands over the proofs for exactly the served accesses.
    let env = oracle_env.finalize().expect("finalize failed");
    let mut validated_env = env;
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

    // the journal: the Steel commitment, then the read answer the verifier decodes
    let journal = validated.journal(validated_env.commitment());
    risc0_zkvm::guest::env::commit_slice(&journal);
}

risc0_zkvm::guest::entry!(main);
