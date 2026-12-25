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

//! End-to-end test: the Ziren guest fetches chain state through the state oracle hook (no host
//! preflight), executes the demo app against a local anvil node, and commits the validated
//! commitment.

use alloy::network::TransactionBuilder;
use alloy::providers::{Provider, ProviderBuilder};
use alloy_primitives::U256;
use alloy_sol_types::SolValue;
use steel_core::{Commitment, ethereum::STEEL_TEST_PRAGUE_CHAIN_SPEC};
use steel_ziren_host::EthOracleZiren;
use zkm_sdk::{ProverClient, ZKMStdin, include_elf};

/// The Ziren guest ELF built by `zkm-build` from `../guest`.
const ELF: &[u8] = include_elf!("zkm-guest-steel");

#[tokio::test(flavor = "multi_thread")]
async fn oracle_guest_end_to_end() {
    // spin up anvil with the steel test chain spec and deploy the demo contract
    let chain_id = STEEL_TEST_PRAGUE_CHAIN_SPEC.chain_id();
    let fork = STEEL_TEST_PRAGUE_CHAIN_SPEC.active_fork(0, 0).unwrap();
    let provider = ProviderBuilder::new()
        .connect_anvil_with_wallet_and_config(|anvil| {
            anvil
                .chain_id(chain_id)
                .port(18555u16)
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
    // endpoint of the anvil instance spawned above (pinned port)
    let rpc_url = "http://localhost:18555";

    // host side: install the RPC-backed state oracle as a Ziren runtime hook and execute the
    // guest — no preflight. Ziren's executor is synchronous, so run it on a scoped thread with
    // its own tokio runtime for the oracle's RPC calls.
    let chain_spec = STEEL_TEST_PRAGUE_CHAIN_SPEC.clone();
    let public_values = std::thread::scope(|scope| {
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let result = rt.block_on(async move {
                let oracle_provider = ProviderBuilder::new().connect_http(rpc_url.parse().unwrap());
                let oracle = EthOracleZiren::new(oracle_provider, chain_spec);
                let mut stdin = ZKMStdin::new();
                stdin.write(&contract);
                stdin.write(&block_number);
                let client = ProverClient::new();
                let action = oracle.install_execute(client.execute(ELF, &stdin));
                action.run().map(|(pv, _report)| pv)
            });
            result_tx.send(result).unwrap();
        });
        result_rx.recv().unwrap()
    })
    .unwrap();

    // the public values are the ABI-encoded commitment: (id, digest, configID)
    let journal = public_values.as_slice();
    assert_eq!(journal.len(), Commitment::ABI_ENCODED_SIZE);
    let commitment = Commitment::abi_decode(journal).unwrap();
    assert_eq!(
        commitment.digest, block_hash,
        "commitment must be the block hash"
    );
    assert_eq!(commitment.id, U256::from(block_number));
    assert_eq!(commitment.configID, STEEL_TEST_PRAGUE_CHAIN_SPEC.digest());
}
