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

//! risc0 call-proof guest: executes a set of EVM calls against a committed block's state (each
//! with an arbitrary gas limit), and commits
//! `commitment.abi_encode() (96 bytes) || abi_encode_params(CallResult[])`.
//!
//! Input to the guest (`env::read`): `CallProofRequest` (chain_id, block, calls).
//!
//! Journal: the 96-byte commitment followed by the ABI-encoded `CallResult[]` tail.

// `entry!(main)` defines the real entry point; suppress the standard one.
#![no_main]

use steel_callproof::{CallOutcome, CallProofRequest, call_proof_request, journal};
use steel_risc0_core::init;

fn main() {
    let request: CallProofRequest = risc0_zkvm::guest::env::read();
    let chain_spec = request.chain_spec().expect("unknown chain id").clone();

    // phase 1: recording. State accesses are served by the host as raw values.
    let mut oracle_env = init(chain_spec, request.block).expect("oracle init failed");
    let recorded: Vec<CallOutcome> =
        call_proof_request(&mut oracle_env, &request).expect("recording pass failed");

    // phase 2: validation. The host hands over the proofs for exactly the served accesses.
    let mut validated_env = oracle_env.finalize().expect("finalize failed");
    let validated: Vec<CallOutcome> =
        call_proof_request(&mut validated_env, &request).expect("validation pass failed");
    assert_eq!(
        recorded, validated,
        "recording/validation mismatch (proven state disagrees)"
    );

    // the journal: the Steel commitment, then the call outcomes the verifier decodes
    let j = journal(validated_env.commitment(), &validated);
    risc0_zkvm::guest::env::commit_slice(&j);
}

risc0_zkvm::guest::entry!(main);
