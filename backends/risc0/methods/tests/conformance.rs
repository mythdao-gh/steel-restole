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

//! risc0 conformance: the guest consumes the pinned fixtures and must produce the recorded
//! 96-byte `Steel.sol` journal (plus the conformance app's call result) on every codec.

use risc0_guest_methods::CONFORMANCE_ELF;
use risc0_zkvm::{ExecutorEnv, default_executor};
use steel_conformance::{FIXTURE_NAMES, expected_journal, postcard_input};

/// Codec selector values (mirror `guest/src/bin/conformance.rs`).
const CODEC_POSTCARD: u32 = 0;
const CODEC_CBOR: u32 = 1;

fn run_fixture(codec: u32, bytes: &[u8]) -> Vec<u8> {
    let mut builder = ExecutorEnv::builder();
    builder.write(&codec).unwrap();
    builder.write(&(bytes.len() as u32)).unwrap();
    builder.write_slice(bytes);
    let env = builder.build().unwrap();
    default_executor()
        .execute(env, CONFORMANCE_ELF)
        .unwrap()
        .journal
        .bytes
}

#[test]
fn risc0_matches_conformance_journals() {
    for name in FIXTURE_NAMES {
        let postcard = postcard_input(name);
        let journal = run_fixture(CODEC_POSTCARD, &postcard);

        // journal = 96-byte ABI journal || 32-byte call result
        assert_eq!(journal.len(), 96 + 32, "{name}: unexpected journal length");
        assert_eq!(
            &journal[..96],
            expected_journal(name).as_slice(),
            "{name}: journal mismatch"
        );

        // codec swap-ability: CBOR (production default) yields the same journal
        let input = steel_conformance::decode_postcard(&postcard).unwrap();
        let cbor = steel_conformance::encode_cbor(&input).unwrap();
        let journal_cbor = run_fixture(CODEC_CBOR, &cbor);
        assert_eq!(journal_cbor, journal, "{name}: CBOR journal differs");
    }
}
