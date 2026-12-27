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

//! Ziren call-proof: the guest executes a set of EVM calls (arbitrary gas limit) against a
//! committed block's state through the state oracle hook, and commits
//! `commitment || abi_encode_params(CallResult[])`.
//!
//! Run in release mode — the Ziren CPU executor is ~10x slower in debug.

use alloy::providers::ProviderBuilder;
use steel_conformance::callproof::seed_callproof;
use steel_ziren_host::EthOracleZiren;
use zkm_sdk::{ProverClient, ZKMStdin, include_elf};

const ELF: &[u8] = include_elf!("callproof");
const PORT: u16 = 18557;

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

    let rpc_url = format!("http://localhost:{PORT}");
    let public_values = std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let result = rt.block_on(async move {
                let oracle_provider = ProviderBuilder::new().connect_http(rpc_url.parse().unwrap());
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

    vector
        .assert_journal(public_values.as_slice())
        .expect("journal must match the vector");
}
