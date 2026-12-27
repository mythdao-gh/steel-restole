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

//! Airbender (RISC-V) call-proof guest: executes a set of EVM calls against a committed block's
//! state (arbitrary gas limit per call), and commits the journal binding
//! `keccak256(commitment.abi_encode() || abi_encode_params(CallResult[]))` in its 8 output words.
//!
//! Input to the guest (`airbender::guest::read`): `CallProofRequest`.
//!
//! Output: the 8 little-endian words of `keccak256(journal)`.

// `airbender::main` expands the real entry point; suppress the standard one.
#![no_main]

use steel_airbender_core::init;
use steel_callproof::{call_proof_request, journal, CallOutcome, CallProofRequest};

#[airbender::main]
fn main() -> [u32; 8] {
    let request: CallProofRequest = airbender::guest::read().expect("failed to read request");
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

    let j = journal(validated_env.commitment(), &validated);
    let digest = alloy_primitives::keccak256(&j);
    let mut words = [0u32; 8];
    for (i, word) in words.iter_mut().enumerate() {
        let start = i * 4;
        *word = u32::from_le_bytes([
            digest[start],
            digest[start + 1],
            digest[start + 2],
            digest[start + 3],
        ]);
    }
    words
}
