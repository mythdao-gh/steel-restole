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

//! SP1 call-proof end-to-end, via the **prefetched** oracle protocol.
//!
//! SP1's guest input is a pre-filled buffer (no guest→host callback), so the host runs the app
//! once natively to record the oracle's responses (the *preflight*) and then hands them to the
//! guest in order. This test exercises that exact flow without needing SP1's proving toolchain:
//!
//! 1. run the app natively against a **recording** transport (RPC-backed) to collect the ordered
//!    encoded responses;
//! 2. replay the app against a **prefetched** transport (the same one the guest uses) holding
//!    exactly those responses, and check the journal matches the shared vector.
//!
//! The prefetched transport is what `steel-sp1-core`'s guest glue feeds `EthOracleEnv`; the
//! recording transport is the same `RecordingTransport` the host uses to build `SP1Stdin`.

use alloy::providers::ProviderBuilder;
use steel_conformance::callproof::{CallProofVector, seed_callproof};
use steel_core::ethereum::STEEL_TEST_OSAKA_CHAIN_SPEC;
use steel_core::oracle::{CborCodec, EthOracleEnv};

const PORT: u16 = 18549;

/// Replay `responses` through the guest transport and return the journal.
fn replay(
    responses: Vec<Vec<u8>>,
    request: &steel_callproof::CallProofRequest,
    vector: &CallProofVector,
) -> Vec<u8> {
    let chain_spec = STEEL_TEST_OSAKA_CHAIN_SPEC.clone();
    let transport = steel_sp1_core::Sp1PrefetchedTransport::new(responses);
    let mut env: EthOracleEnv<_, CborCodec> = EthOracleEnv::init(chain_spec, request.block, transport).expect("oracle init");
    let recorded = steel_callproof::call_proof_request(&mut env, request).expect("recording");
    let mut validated_env = env.finalize().expect("finalize");
    let validated =
        steel_callproof::call_proof_request(&mut validated_env, request).expect("validation");
    assert_eq!(recorded, validated, "recording and validation must agree");
    let journal = steel_callproof::journal(validated_env.commitment(), &validated);
    let _ = vector;
    journal
}

#[tokio::test(flavor = "multi_thread")]
async fn sp1_preflight_records_and_replay_matches_the_vector() {
    let chain_spec = STEEL_TEST_OSAKA_CHAIN_SPEC.clone();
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

    // 1. preflight: run the app natively against a recording transport (RPC-backed)
    let rpc_url = format!("http://localhost:{PORT}");
    let chain_for_preflight = chain_spec.clone();
    let req_for_preflight = request.clone();
    let responses = std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        scope.spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            let out = rt.block_on(async move {
                let oracle_provider =
                    ProviderBuilder::new().connect_http(rpc_url.parse().unwrap());
                let (recorder, shared) = steel_sp1_host::RecordingTransport::shared(
                    oracle_provider,
                    chain_for_preflight.clone(),
                );
                let mut env: EthOracleEnv<_, CborCodec> = EthOracleEnv::init(
                    chain_for_preflight,
                    req_for_preflight.block,
                    recorder,
                )
                .expect("preflight init");
                let recorded =
                    steel_callproof::call_proof_request(&mut env, &req_for_preflight)
                        .expect("preflight recording");
                let mut validated = env.finalize().expect("preflight finalize");
                let validated = steel_callproof::call_proof_request(
                    &mut validated,
                    &req_for_preflight,
                )
                .expect("preflight validation");
                assert_eq!(recorded, validated);
                shared.take()
            });
            tx.send(out).unwrap();
        });
        rx.recv().unwrap()
    });

    // 2. replay the recorded responses through the prefetched transport (the guest transport)
    let journal = replay(responses, &request, &vector);

    // 3. the journal must match the vector's assertions
    vector
        .assert_journal(&journal)
        .expect("journal must match the vector");
}
