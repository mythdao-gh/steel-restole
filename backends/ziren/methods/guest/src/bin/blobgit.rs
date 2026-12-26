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

//! Ziren (zkMIPS) blob-git read guest: proves a `BlobGit` repo's ref table + anchor at a recent
//! block through the state oracle hook (no host preflight).
//!
//! Input to the guest (`zkm_zkvm::io::read`): `BlobGitReadRequest`.
//!
//! Journal: `commitment.abi_encode()` (96 bytes) || `abi_encode_params(repoId, anchorRoot,
//! refNames, commits, blobHashes)`.

#![no_std]
#![no_main]

zkm_zkvm::entrypoint!(main);

extern crate alloc;

use alloy_primitives::U256;
use steel_core::oracle::OracleBlockId;
use steel_guest_test::{BlobGitRead, BlobGitReadRequest};

pub fn main() {
    let request: BlobGitReadRequest = zkm_zkvm::io::read();
    let chain_spec = request.chain_spec().expect("unknown chain id").clone();

    // phase 1: recording. Every state access is served by the host as a raw value.
    let mut oracle_env =
        steel_ziren_core::init(chain_spec, OracleBlockId::Latest).expect("oracle init failed");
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
    zkm_zkvm::io::commit_slice(&journal);
}
