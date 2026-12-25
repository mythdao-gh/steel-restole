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

//! Ziren conformance guest: consumes a pinned fixture (`EthEvmInput` bytes, postcard- or
//! CBOR-encoded), validates it against the Sepolia chain spec, runs the shared conformance app
//! (`IERC20::balanceOf(0)` on Sepolia USDT), and commits the 96-byte `Steel.sol` journal plus
//! the call result.
//!
//! Input to the guest, in order (`zkm_zkvm::io::read`):
//! 1. `codec: u32` — 0 = postcard, 1 = CBOR
//! 2. `bytes: Vec<u8>` (raw, via `read_vec`) — the encoded `EthEvmInput`
//!
//! Journal: `commitment.abi_encode()` (96 bytes) || `value.to_be_bytes::<32>()` (32 bytes).

#![no_std]
#![no_main]

zkm_zkvm::entrypoint!(main);

extern crate alloc;
use alloc::vec::Vec;
use steel_core::ethereum::{ETH_SEPOLIA_CHAIN_SPEC, EthEvmInput};
use steel_core::oracle::{CborCodec, OracleCodec, PostcardCodec};

/// Codec selector values.
const CODEC_POSTCARD: u32 = 0;
const CODEC_CBOR: u32 = 1;

pub fn main() {
    let codec: u32 = zkm_zkvm::io::read();
    let bytes: Vec<u8> = zkm_zkvm::io::read_vec();

    let input: EthEvmInput = match codec {
        CODEC_POSTCARD => PostcardCodec::decode(&bytes).expect("postcard decode failed"),
        CODEC_CBOR => CborCodec::decode(&bytes).expect("cbor decode failed"),
        _ => panic!("unknown codec {codec}"),
    };

    let mut env = input.into_env(&ETH_SEPOLIA_CHAIN_SPEC);
    let value = steel_guest_test::conformance_app(&mut env).expect("conformance app failed");
    // bind the call result into the journal so a divergent revm result is a divergence
    let mut journal = env.commitment().abi_encode();
    journal.extend_from_slice(&value.to_be_bytes::<32>());
    zkm_zkvm::io::commit_slice(&journal);
}
