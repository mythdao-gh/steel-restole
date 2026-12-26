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

//! risc0 blob-git read: the guest proves a `BlobGit` repo's ref table + anchor at a recent
//! block through the state oracle (no host preflight), and commits
//! `commitment || abi_encode_params(repoId, anchorRoot, refNames, commits, blobHashes)`.

use alloy::providers::{ProviderBuilder, WalletProvider};
use risc0_guest_methods::BLOBGIT_ELF;
use risc0_zkvm::{ExecutorEnv, default_executor};
use steel_conformance::blobgit::{assert_journal_matches_vector, seed_blobgit};
use steel_core::ethereum::{BASE_MAINNET_CHAIN_SPEC, STEEL_TEST_PRAGUE_CHAIN_SPEC};
use steel_guest_test::BlobGitReadRequest;
use steel_risc0_host::EthOracleRisc0;

const PORT: u16 = 18546;

/// Runs the blob-git read guest against an anvil configured for `chain_spec` (at `port`) and
/// asserts the journal matches the seeded vector.
async fn run_for_chain_spec(chain_spec: &steel_core::ethereum::EthChainSpec, port: u16) {
    let chain_id = chain_spec.chain_id();
    // anvil's blocks are stamped "now", so run it at the newest fork in the spec; that is
    // also the fork the guest resolves for the latest block it reads.
    let fork = chain_spec
        .forks
        .keys()
        .next_back()
        .expect("chain spec has forks");
    let provider = ProviderBuilder::new()
        .connect_anvil_with_wallet_and_config(|anvil| {
            // `--network ethereum` keeps anvil on the Ethereum fork ladder even for chain ids
            // it would otherwise infer as OP-stack (8453/84532), so the hardfork name resolves.
            anvil.chain_id(chain_id).port(port).args([
                "--hardfork",
                fork.to_string().as_str(),
                "--network",
                "ethereum",
            ])
        })
        .unwrap();
    let signer = provider.default_signer_address();
    let vector = seed_blobgit(provider.clone(), signer, chain_id)
        .await
        .expect("seed BlobGit vector");

    // host side: install the RPC-backed state oracle and execute the guest — no preflight
    let rpc_url = format!("http://localhost:{port}");
    let chain_spec = chain_spec.clone();
    let request = BlobGitReadRequest {
        chain_id,
        contract: vector.contract,
        repo_id: vector.repo_id.to_be_bytes::<32>(),
        ref_names: vector.ref_names.iter().map(|n| n.0).collect(),
    };
    let journal = std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let result = rt.block_on(async move {
                let oracle_provider = ProviderBuilder::new().connect_http(rpc_url.parse().unwrap());
                let oracle = EthOracleRisc0::new(oracle_provider, chain_spec);
                let mut builder = ExecutorEnv::builder();
                oracle.install(&mut builder).unwrap();
                builder.write(&request).unwrap();
                builder
                    .build()
                    .and_then(|env| default_executor().execute(env, BLOBGIT_ELF))
            });
            tx.send(result).unwrap();
        });
        rx.recv().unwrap()
    })
    .unwrap()
    .journal
    .bytes;

    assert_journal_matches_vector(&journal, &vector).expect("journal must match the vector");
}

#[tokio::test(flavor = "multi_thread")]
async fn blobgit_read_guest_end_to_end() {
    run_for_chain_spec(&STEEL_TEST_PRAGUE_CHAIN_SPEC, PORT).await;
}

/// The same read against the Base Mainnet chain spec (OP-stack fork ladder projected onto
/// Ethereum specs): the guest must resolve chain id 8453, run the view calls, and commit the
/// Base configID.
#[tokio::test(flavor = "multi_thread")]
async fn blobgit_read_guest_on_base_spec() {
    run_for_chain_spec(&BASE_MAINNET_CHAIN_SPEC, PORT + 1).await;
}
