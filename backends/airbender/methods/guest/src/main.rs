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

//! Airbender guest: runs the steel demo app through the state oracle.
//!
//! Phase 1 (recording): the app executes against the oracle environment; every state access is
//! served by the host through the non-determinism CSR query protocol (`steel-airbender-core`).
//! Phase 2 (validation): the guest fetches the proof-carrying input for the served access set,
//! validates it against the committed block, and re-runs the app.
//!
//! Airbender's provable public output is 8 registers, so the output is the `Steel.sol`
//! commitment bound as `keccak256(commitment.abi_encode())` — see
//! [`steel_airbender_core::journal_words`].

// `airbender::main` expands the real entry point; suppress the standard one.
#![no_main]

use alloy_primitives::Address;
use steel_core::ethereum::STEEL_TEST_PRAGUE_CHAIN_SPEC;
use steel_core::oracle::OracleBlockId;

/// Entry point: the macro wires the runtime, reads the inputs, and commits the returned words.
#[airbender::main]
fn main() -> [u32; 8] {
    // the demo contract address and commitment block are provided by the host
    let contract: Address = airbender::guest::read().expect("failed to read contract address");
    let block: u64 = airbender::guest::read().expect("failed to read block number");
    let chain_spec = STEEL_TEST_PRAGUE_CHAIN_SPEC.clone();
    // record: run the app against the oracle environment
    let mut oracle_env = steel_airbender_core::init(chain_spec, OracleBlockId::Number(block))
        .expect("oracle init failed");
    let recorded =
        steel_guest_test::app(&mut oracle_env, contract).expect("recording pass failed");
    // validate: fetch proofs for the served access set and re-run against validated state
    let mut env = oracle_env.finalize().expect("finalize failed");
    let validated = steel_guest_test::app(&mut env, contract).expect("validation pass failed");
    assert_eq!(recorded, validated, "recording/validation mismatch");
    steel_airbender_core::journal_words(env.commitment())
}
