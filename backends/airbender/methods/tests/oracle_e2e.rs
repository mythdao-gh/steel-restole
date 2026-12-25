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

//! End-to-end test: the Airbender guest fetches chain state through the state oracle (no host
//! preflight), executes the demo app against a local anvil node, and commits the validated
//! commitment bound into Airbender's 8 public output words.

use airbender_host::{Inputs, Program};
use alloy::network::TransactionBuilder;
use alloy::providers::{Provider, ProviderBuilder};
use alloy_primitives::U256;
use alloy_sol_types::SolValue;
use riscv_transpiler::oracle::{GuestSource, QueryDispatcher, RunMode};
use std::path::PathBuf;
use steel_airbender_host::EthOracleProcessor;
use steel_core::{Commitment, ethereum::STEEL_TEST_PRAGUE_CHAIN_SPEC};

/// The packaged guest artifacts produced by `build.rs`.
fn dist_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("dist/app/airbender-guest-steel")
}

#[tokio::test(flavor = "multi_thread")]
async fn oracle_guest_end_to_end() {
    // spin up anvil with the steel test chain spec and deploy the demo contract
    let chain_id = STEEL_TEST_PRAGUE_CHAIN_SPEC.chain_id();
    let fork = STEEL_TEST_PRAGUE_CHAIN_SPEC.active_fork(0, 0).unwrap();
    let provider = ProviderBuilder::new()
        .connect_anvil_with_wallet_and_config(|anvil| {
            anvil
                .chain_id(chain_id)
                .port(18565u16)
                .args(["--hardfork", fork.to_string().as_str()])
        })
        .unwrap();
    let mut deploy_req = alloy::rpc::types::TransactionRequest::default();
    deploy_req.set_deploy_code(steel_guest_test::DEMO_CONTRACT_INIT);
    let deploy_tx = provider
        .send_transaction(deploy_req)
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    let contract = deploy_tx.contract_address.unwrap();
    assert!(deploy_tx.status(), "demo contract deployment failed");
    let block_number = provider.get_block_number().await.unwrap();
    let block = provider
        .get_block_by_number(block_number.into())
        .await
        .unwrap()
        .unwrap();
    let block_hash = block.header.hash;
    let rpc_url = "http://localhost:18565";

    // the guest inputs: contract address, then block number
    let mut inputs = Inputs::new();
    inputs.push(&contract).unwrap();
    inputs.push(&block_number).unwrap();
    let input_words = inputs.words().to_vec();

    // host side: install the RPC-backed state oracle as the query processor on Airbender's
    // non-determinism CSR. The transpiler runner is synchronous, so run it on a scoped thread
    // with its own tokio runtime for the oracle's RPC calls.
    let chain_spec = STEEL_TEST_PRAGUE_CHAIN_SPEC.clone();
    let output = std::thread::scope(|scope| {
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let result = rt.block_on(async move {
                let oracle_provider = ProviderBuilder::new().connect_http(rpc_url.parse().unwrap());
                let processor = EthOracleProcessor::new(oracle_provider, chain_spec);
                let mut dispatcher = QueryDispatcher::new(RunMode::RiscVRun);
                dispatcher.add_external_processor(processor);
                // the guest first reads its plain inputs (contract, block), then queries the oracle
                let source = GuestSource::new(input_words, dispatcher);
                let program = Program::load(dist_dir()).expect("load guest artifacts");
                let runner = program.transpiler_runner().build().expect("build runner");
                let execution = runner.run_with_source(source).expect("run guest");
                execution.receipt.output
            });
            result_tx.send(result).unwrap();
        });
        result_rx.recv().unwrap()
    });

    // the 8 output words are the 32-byte keccak256 binding of the 96-byte ABI journal
    let commitment = Commitment::new(
        0,
        block_number,
        block_hash,
        STEEL_TEST_PRAGUE_CHAIN_SPEC.digest(),
    );
    let expected = steel_airbender_core::journal_words(&commitment);
    assert_eq!(output, expected, "output must be the commitment binding");
    // and the ABI journal itself stays the Steel.sol contract: check the fields round-trip
    let journal = commitment.abi_encode();
    assert_eq!(journal.len(), Commitment::ABI_ENCODED_SIZE);
    let decoded = Commitment::abi_decode(&journal).unwrap();
    assert_eq!(decoded.digest, block_hash);
    assert_eq!(decoded.id, U256::from(block_number));
    assert_eq!(decoded.configID, STEEL_TEST_PRAGUE_CHAIN_SPEC.digest());
    let _ = SolValue::abi_encode(&decoded);
}
