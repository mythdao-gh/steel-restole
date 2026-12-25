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

//! Ziren conformance: the guest consumes the pinned fixtures and must produce the recorded
//! 96-byte `Steel.sol` journal (plus the conformance app's call result) on every codec.
//!
//! Run in release mode — the Ziren CPU executor is ~10x slower in debug:
//! `RUSTUP_TOOLCHAIN=nightly-2026-09-17 cargo test --release -p zkm-guest-methods --test conformance`.

use steel_core::oracle::{CborCodec, OracleCodec, PostcardCodec};
use steel_core::ethereum::EthEvmInput;
use zkm_sdk::{ProverClient, ZKMStdin, include_elf};

/// The Ziren guest ELF for the conformance binary (`zkm-guest-steel` bin `conformance`).
const ELF: &[u8] = include_elf!("conformance");

/// Codec selector values (mirror `guest/src/bin/conformance.rs`).
const CODEC_POSTCARD: u32 = 0;
const CODEC_CBOR: u32 = 1;

fn fixtures_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/fixtures")
}

fn expected_journal(name: &str) -> Vec<u8> {
    let hex = std::fs::read_to_string(fixtures_dir().join(format!("{name}.journal"))).unwrap();
    let hex = hex.trim();
    (0..96)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn postcard_input(name: &str) -> Vec<u8> {
    std::fs::read(fixtures_dir().join(format!("{name}.postcard"))).unwrap()
}

fn run_guest(codec: u32, bytes: &[u8]) -> Vec<u8> {
    let client = ProverClient::new();
    let mut stdin = ZKMStdin::new();
    stdin.write(&codec);
    stdin.write_vec(bytes.to_vec());
    let (public_values, _report) = client
        .execute(ELF, &stdin)
        .run()
        .expect("ziren execution failed");
    public_values.as_slice().to_vec()
}

#[test]
fn ziren_matches_conformance_journals() {
    for name in ["beacon_input", "history_input", "eip2935_history_input"] {
        let postcard = postcard_input(name);
        let journal = run_guest(CODEC_POSTCARD, &postcard);

        assert_eq!(journal.len(), 96 + 32, "{name}: unexpected journal length");
        assert_eq!(
            &journal[..96],
            expected_journal(name).as_slice(),
            "{name}: journal mismatch"
        );

        // codec swap-ability: CBOR (production default) yields the same journal
        let input: EthEvmInput = PostcardCodec::decode(&postcard).unwrap();
        let cbor = CborCodec::encode(&input).unwrap();
        let journal_cbor = run_guest(CODEC_CBOR, &cbor);
        assert_eq!(journal_cbor, journal, "{name}: CBOR journal differs");
    }
}
