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

//! Airbender conformance: the guest consumes the pinned fixtures and must produce the recorded
//! 96-byte `Steel.sol` journal (plus the conformance app's call result) on every codec, bound
//! into Airbender's 8 public output words.
//!
//! Airbender's public output is 8 words, so the journal is committed as
//! `keccak256(journal || value.to_be_bytes::<32>())` — the same binding the backend's own
//! `journal_words` uses.

use airbender_host::{Inputs, Program, Runner};
use alloy_primitives::keccak256;
use steel_conformance::{
    FIXTURE_NAMES, decode_postcard, encode_cbor, expected_journal, postcard_input,
};

/// Codec selector values (mirror `guest/src/bin/conformance.rs`).
const CODEC_POSTCARD: u32 = 0;
const CODEC_CBOR: u32 = 1;

fn dist_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("dist/app/conformance")
}

fn run_guest(codec: u32, bytes: &[u8]) -> [u32; 8] {
    let mut inputs = Inputs::new();
    inputs.push(&codec).unwrap();
    inputs.push(&bytes.to_vec()).unwrap();
    let program = Program::load(dist_dir()).expect("load conformance guest artifacts");
    let runner = program.transpiler_runner().build().expect("build runner");
    let execution = runner.run(inputs.words()).expect("run guest");
    execution.receipt.output
}

/// The expected 8-word Airbender output for a fixture: keccak256(journal || 32-byte value).
fn expected_words(name: &str) -> [u32; 8] {
    // the conformance app returns balanceOf(0) on Sepolia USDT; derive it from the journal's
    // counterpart by re-running the reference on the fixture
    let input = decode_postcard(&postcard_input(name)).unwrap();
    let (_journal, value) =
        steel_conformance::run_reference(input, &steel_core::ethereum::ETH_SEPOLIA_CHAIN_SPEC)
            .unwrap();
    let mut journal = expected_journal(name);
    journal.extend_from_slice(&value.to_be_bytes::<32>());
    let digest = keccak256(&journal);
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

#[test]
fn airbender_matches_conformance_journals() {
    for name in FIXTURE_NAMES {
        let postcard = postcard_input(name);
        let output = run_guest(CODEC_POSTCARD, &postcard);
        assert_eq!(
            output,
            expected_words(name),
            "{name}: output mismatch (postcard)"
        );

        // codec swap-ability: CBOR (production default) yields the same output
        let input = decode_postcard(&postcard).unwrap();
        let cbor = encode_cbor(&input).unwrap();
        let output_cbor = run_guest(CODEC_CBOR, &cbor);
        assert_eq!(output_cbor, output, "{name}: CBOR output differs");
    }
}
