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

//! Airbender blob-git read: the guest proves a `BlobGit` repo's ref table + anchor at a recent
//! block through the state oracle (no host preflight), and commits the journal binding
//! `keccak256(commitment || abi_encode_params(repoId, anchorRoot, refNames, commits, blobHashes))`
//! in its 8 public output words.

use airbender_host::{Inputs, Program};
use alloy::providers::{ProviderBuilder, WalletProvider};
use alloy_primitives::keccak256;
use riscv_transpiler::oracle::{GuestSource, QueryDispatcher, RunMode};
use std::path::PathBuf;
use steel_airbender_host::EthOracleProcessor;
use steel_conformance::blobgit::seed_blobgit;
use steel_core::ethereum::STEEL_TEST_PRAGUE_CHAIN_SPEC;
use steel_guest_test::BlobGitReadRequest;

/// The packaged guest artifacts produced by `build.rs`.
fn dist_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("dist/app/blobgit")
}

const PORT: u16 = 18566;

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
    let mut inputs = Inputs::new();
    inputs.push(&request).unwrap();
    let input_words = inputs.words().to_vec();

    // the transpiler runner is synchronous: run it on a scoped thread with its own runtime
    let output = std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let result = rt.block_on(async move {
                let oracle_provider =
                    ProviderBuilder::new().connect_http(rpc_url.parse().unwrap());
                let processor = EthOracleProcessor::new(oracle_provider, chain_spec);
                let mut dispatcher = QueryDispatcher::new(RunMode::RiscVRun);
                dispatcher.add_external_processor(processor);
                let source = GuestSource::new(input_words, dispatcher);
                let program = Program::load(dist_dir()).expect("load guest artifacts");
                let runner = program.transpiler_runner().build().expect("build runner");
                let execution = runner.run_with_source(source).expect("run guest");
                execution.receipt.output
            });
            tx.send(result).unwrap();
        });
        rx.recv().unwrap()
    });

    // the 8 output words are the keccak256 binding of the full journal
    let journal = vector.expected_journal();
    // the expected journal decodes back to the vector (commitment + tail)
    steel_conformance::blobgit::assert_journal_matches_vector(&journal, &vector)
        .expect("expected journal must match the vector");

    let digest = keccak256(&journal);
    let mut expected = [0u32; 8];
    for (i, word) in expected.iter_mut().enumerate() {
        let start = i * 4;
        *word = u32::from_le_bytes([
            digest[start],
            digest[start + 1],
            digest[start + 2],
            digest[start + 3],
        ]);
    }
    assert_eq!(output, expected, "output must be keccak256(journal)");
}
