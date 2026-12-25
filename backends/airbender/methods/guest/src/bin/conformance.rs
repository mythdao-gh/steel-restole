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

//! Airbender conformance guest: consumes a pinned fixture (`EthEvmInput` bytes, postcard- or
//! CBOR-encoded), validates it against the Sepolia chain spec, runs the shared conformance app
//! (`IERC20::balanceOf(0)` on Sepolia USDT), and commits the 96-byte `Steel.sol` journal bound
//! into Airbender's 8 public output words.
//!
//! Input to the guest, in order (`airbender::guest::read`):
//! 1. `codec: u32` — 0 = postcard, 1 = CBOR
//! 2. `bytes: Vec<u8>` — the encoded `EthEvmInput`
//!
//! Output: the 8 words of `keccak256(journal || value.to_be_bytes::<32>())`, i.e. the Airbender
//! journal binding of the conformance journal + call result (see `journal_words`).

// `airbender::main` expands the real entry point; suppress the standard one.
#![no_main]

use steel_core::ethereum::{ETH_SEPOLIA_CHAIN_SPEC, EthEvmInput};
use steel_core::oracle::{CborCodec, OracleCodec, PostcardCodec};

/// Codec selector values.
const CODEC_POSTCARD: u32 = 0;
const CODEC_CBOR: u32 = 1;

#[airbender::main]
fn main() -> [u32; 8] {
    let codec: u32 = airbender::guest::read().expect("failed to read codec");
    let bytes: Vec<u8> = airbender::guest::read().expect("failed to read input bytes");

    let input: EthEvmInput = match codec {
        CODEC_POSTCARD => PostcardCodec::decode(&bytes).expect("postcard decode failed"),
        CODEC_CBOR => CborCodec::decode(&bytes).expect("cbor decode failed"),
        _ => panic!("unknown codec {codec}"),
    };

    let mut env = input.into_env(&ETH_SEPOLIA_CHAIN_SPEC);
    let value = steel_guest_test::conformance_app(&mut env).expect("conformance app failed");
    let mut journal = env.commitment().abi_encode();
    journal.extend_from_slice(&value.to_be_bytes::<32>());
    // Airbender's output is 8 words: commit keccak256(journal), the journal binding
    let digest = alloy_primitives::keccak256(&journal);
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
