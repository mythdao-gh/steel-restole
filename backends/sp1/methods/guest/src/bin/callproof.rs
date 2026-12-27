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

//! SP1 call-proof guest: executes a set of EVM calls (arbitrary gas limit) against a committed
//! block's state through the **prefetched** state oracle, and commits
//! `commitment.abi_encode() (96 bytes) || abi_encode_params(CallResult[])`.
//!
//! Input to the guest, in order (`sp1_zkvm::io::read`):
//! 1. `count: u32` — how many prefetched oracle responses follow
//! 2. `count` × `read_vec()` — the encoded `OracleResponse`s, in the order the preflight recorded
//! 3. `CallProofRequest` (chain_id, block, calls)
//!
//! Journal: the 96-byte commitment followed by the ABI-encoded `CallResult[]` tail.

use steel_callproof::{CallOutcome, CallProofRequest, call_proof_request, journal};

fn main() {
    // the host preflights the app natively and writes the oracle's responses ahead of our own
    // input; read the block request first, then let `init` consume the responses
    let request: CallProofRequest = sp1_zkvm::io::read();
    let chain_spec = request.chain_spec().expect("unknown chain id").clone();
    let responses = steel_sp1_core::read_prefetched();

    // phase 1: recording, served from the prefetched responses.
    let mut oracle_env =
        steel_sp1_core::init_with_responses(chain_spec, request.block, responses)
            .expect("oracle init failed");
    let recorded: Vec<CallOutcome> =
        call_proof_request(&mut oracle_env, &request).expect("recording pass failed");

    // phase 2: validation. The prefetched Finalize response carries the proofs for exactly the
    // accesses the recording pass served; the guest validates them.
    let mut validated_env = oracle_env.finalize().expect("finalize failed");
    let validated: Vec<CallOutcome> =
        call_proof_request(&mut validated_env, &request).expect("validation pass failed");
    assert_eq!(
        recorded, validated,
        "recording/validation mismatch (proven state disagrees)"
    );

    let j = journal(validated_env.commitment(), &validated);
    sp1_zkvm::io::commit_slice(&j);
}

sp1_zkvm::entrypoint!(main);
