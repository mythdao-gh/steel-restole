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

//! risc0 guest: runs the steel demo app with no host preflight.
//!
//! Phase 1 (recording): the app executes against the oracle environment; every state access is
//! served by the host through the `slice_io` syscall channel.
//! Phase 2 (validation): the guest fetches the proof-carrying input for the served access set,
//! validates it against the committed block, and re-runs the app.
//! The 96-byte commitment is committed to the journal in `Steel.sol` ABI encoding.

// `entry!(main)` defines the real entry point; suppress the standard one.
#![no_main]

use steel_core::ethereum::STEEL_TEST_PRAGUE_CHAIN_SPEC;
use steel_core::oracle::OracleBlockId;

fn main() {
    // sanity: guest keccak must match the standard
    let h = alloy_primitives::keccak256(b"");
    assert_eq!(
        h,
        alloy_primitives::b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
        "guest keccak broken"
    );
    // the demo contract address and commitment block are provided by the host
    let contract: alloy_primitives::Address = risc0_zkvm::guest::env::read();
    let block: u64 = risc0_zkvm::guest::env::read();
    let chain_spec = STEEL_TEST_PRAGUE_CHAIN_SPEC.clone();
    // record: run the app against the oracle environment
    let mut oracle_env = steel_risc0_core::init(chain_spec, OracleBlockId::Number(block))
        .expect("oracle init failed");
    let recorded = steel_guest_test::app(&mut oracle_env, contract).expect("recording pass failed");
    // validate: fetch proofs for the served access set and re-run against validated state
    let mut env = oracle_env.finalize().expect("finalize failed");
    let validated = steel_guest_test::app(&mut env, contract).expect("validation pass failed");
    assert_eq!(recorded, validated, "recording/validation mismatch");
    steel_risc0_core::commit_journal(env.commitment());
}

risc0_zkvm::guest::entry!(main);
