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

//! Airbender call-proof: the guest executes a set of EVM calls (arbitrary gas limit) against a
//! committed block's state and commits the journal binding
//! `keccak256(commitment || abi_encode_params(CallResult[]))` in its 8 public output words.

use airbender_host::{Inputs, Program};
use alloy::providers::ProviderBuilder;
use alloy_primitives::keccak256;
use riscv_transpiler::oracle::{GuestSource, QueryDispatcher, RunMode};
use std::path::PathBuf;
use steel_airbender_host::EthOracleProcessor;
use steel_conformance::callproof::seed_callproof;

fn dist_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("dist/app/callproof")
}

const PORT: u16 = 18567;

#[tokio::test(flavor = "multi_thread")]
async fn callproof_guest_end_to_end() {
    let chain_spec = steel_core::ethereum::STEEL_TEST_OSAKA_CHAIN_SPEC.clone();
    let fork = chain_spec.active_fork(0, 0).unwrap();
    let provider = ProviderBuilder::new()
        .connect_anvil_with_wallet_and_config(|anvil| {
            anvil
                .chain_id(chain_spec.chain_id())
                .port(PORT)
                .args(["--hardfork", fork.to_string().as_str()])
        })
        .unwrap();
    let vector = seed_callproof(provider.clone())
        .await
        .expect("seed callproof vector");
    let request = vector.request();

    let mut inputs = Inputs::new();
    inputs.push(&request).unwrap();
    let input_words = inputs.words().to_vec();

    let rpc_url = format!("http://localhost:{PORT}");
    let output = std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let result = rt.block_on(async move {
                let oracle_provider = ProviderBuilder::new().connect_http(rpc_url.parse().unwrap());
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

    // Airbender's 8 output words are the keccak256 binding of the full journal. Rebuild the
    // expected journal from the vector by executing the same calls host-side (Steel's own EVM).
    let expected_journal =
        steel_conformance::callproof::expected_journal(provider.clone(), &vector)
            .await
            .expect("expected journal");
    // the expected journal must decode to the vector
    vector
        .assert_journal(&expected_journal)
        .expect("expected journal matches the vector");

    let digest = keccak256(&expected_journal);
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
