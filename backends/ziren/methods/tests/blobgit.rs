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

//! Ziren blob-git read: the guest proves a `BlobGit` repo's ref table + anchor at a recent
//! block through the state oracle hook (no host preflight), and commits
//! `commitment || abi_encode_params(repoId, anchorRoot, refNames, commits, blobHashes)`.
//!
//! Run in release mode — the Ziren CPU executor is ~10x slower in debug:
//! `RUSTUP_TOOLCHAIN=nightly-2026-09-17 cargo test --release -p zkm-guest-methods --test blobgit`.

use alloy::providers::{ProviderBuilder, WalletProvider};
use steel_conformance::blobgit::{assert_journal_matches_vector, seed_blobgit};
use steel_core::ethereum::STEEL_TEST_PRAGUE_CHAIN_SPEC;
use steel_guest_test::BlobGitReadRequest;
use steel_ziren_host::EthOracleZiren;
use zkm_sdk::{ProverClient, ZKMStdin, include_elf};

/// The Ziren guest ELF for the blob-git binary.
const ELF: &[u8] = include_elf!("blobgit");

const PORT: u16 = 18556;

#[tokio::test(flavor = "multi_thread")]
async fn blobgit_read_guest_end_to_end() {
    let chain_id = STEEL_TEST_PRAGUE_CHAIN_SPEC.chain_id();
    let fork = STEEL_TEST_PRAGUE_CHAIN_SPEC.active_fork(0, 0).unwrap();
    let provider = ProviderBuilder::new()
        .connect_anvil_with_wallet_and_config(|anvil| {
            anvil
                .chain_id(chain_id)
                .port(PORT)
                .args(["--hardfork", fork.to_string().as_str()])
        })
        .unwrap();
    let signer = provider.default_signer_address();
    let vector = seed_blobgit(provider.clone(), signer, chain_id)
        .await
        .expect("seed BlobGit vector");

    let rpc_url = format!("http://localhost:{PORT}");
    let chain_spec = STEEL_TEST_PRAGUE_CHAIN_SPEC.clone();
    let request = BlobGitReadRequest {
        chain_id,
        contract: vector.contract,
        repo_id: vector.repo_id.to_be_bytes::<32>(),
        ref_names: vector.ref_names.iter().map(|n| n.0).collect(),
    };

    // Ziren's executor is synchronous: run it on a scoped thread with its own runtime.
    let public_values = std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let result = rt.block_on(async move {
                let oracle_provider =
                    ProviderBuilder::new().connect_http(rpc_url.parse().unwrap());
                let oracle = EthOracleZiren::new(oracle_provider, chain_spec);
                let mut stdin = ZKMStdin::new();
                stdin.write(&request);
                let client = ProverClient::new();
                let action = oracle.install_execute(client.execute(ELF, &stdin));
                action.run().map(|(pv, _report)| pv)
            });
            tx.send(result).unwrap();
        });
        rx.recv().unwrap()
    })
    .unwrap();

    assert_journal_matches_vector(public_values.as_slice(), &vector)
        .expect("journal must match the vector");
}
