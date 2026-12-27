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

//! Cross-zkVM conformance harness.
//!
//! One pinned fixture (an `EthEvmInput`, postcard-encoded) is consumed by every backend's guest;
//! each must produce the identical 96-byte `Steel.sol` journal and the identical `revm` call
//! result. Postcard is forced for fixtures (compact, schema-less) so they stay cross-comparable;
//! the production CBOR default is checked separately for codec swap-ability.

pub mod blobgit;
pub mod callproof;

use alloy_primitives::U256;
use steel_core::{
    Commitment,
    ethereum::{EthChainSpec, EthEvmInput},
};

/// Names of the checked-in conformance fixtures (see `conformance/fixtures/`).
pub const FIXTURE_NAMES: &[&str] = &["beacon_input", "history_input", "eip2935_history_input"];

/// A pinned fixture: a postcard-encoded `EthEvmInput` (the exact bytes a guest receives).
#[derive(Debug, Clone)]
pub struct Fixture {
    /// Postcard-encoded `EthEvmInput` bytes.
    pub postcard_input: Vec<u8>,
}

/// Decodes a postcard fixture into the input type.
pub fn decode_postcard(bytes: &[u8]) -> anyhow::Result<EthEvmInput> {
    Ok(postcard::from_bytes(bytes)?)
}

/// Encodes an input with postcard (the test/fixture codec).
pub fn encode_postcard(input: &EthEvmInput) -> anyhow::Result<Vec<u8>> {
    Ok(postcard::to_allocvec(input)?)
}

/// Encodes an input with CBOR (the production default), to prove codec swap-ability.
pub fn encode_cbor(input: &EthEvmInput) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    ciborium::into_writer(input, &mut buf)?;
    Ok(buf)
}

/// Decodes a CBOR-encoded input.
pub fn decode_cbor(bytes: &[u8]) -> anyhow::Result<EthEvmInput> {
    Ok(ciborium::from_reader(bytes)?)
}

/// Host-side reference: validates `input` against `chain_spec`, runs the shared conformance
/// app (`IERC20::balanceOf(0)` on the Sepolia USDT contract), and returns the `Steel.sol` ABI
/// journal bytes plus the app's call result.
pub fn run_reference(
    input: EthEvmInput,
    chain_spec: &EthChainSpec,
) -> anyhow::Result<(Vec<u8>, U256)> {
    let mut env = input.into_env(chain_spec);
    let value = steel_guest_test::conformance_app(&mut env)?;
    let journal = env.commitment().abi_encode();
    Ok((journal, value))
}

/// The 96-byte journal for a commitment.
pub fn journal(commitment: &Commitment) -> Vec<u8> {
    commitment.abi_encode()
}

/// Directory holding the checked-in fixture files.
pub fn fixtures_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

/// Reads the expected 96-byte journal of a fixture (hex, one line).
pub fn expected_journal(name: &str) -> Vec<u8> {
    let hex = std::fs::read_to_string(fixtures_dir().join(format!("{name}.journal")))
        .unwrap_or_else(|err| panic!("missing expected journal for {name}: {err}"));
    let hex = hex.trim();
    assert_eq!(hex.len(), 192, "{name}: journal must be 96 bytes of hex");
    (0..96)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

/// Reads the postcard-encoded input of a fixture.
pub fn postcard_input(name: &str) -> Vec<u8> {
    std::fs::read(fixtures_dir().join(format!("{name}.postcard")))
        .unwrap_or_else(|err| panic!("missing postcard fixture {name}: {err}"))
}
