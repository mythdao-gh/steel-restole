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

//! The conformance fixture registry: postcard-encoded `EthEvmInput`s (encoded from the checked-in
//! Sepolia testdata) plus the 96-byte `Steel.sol` journal each must produce.
//!
//! Backends consume `fixtures/<name>.postcard` and assert the journal equals
//! `fixtures/<name>.journal`.

use steel_conformance::{
    FIXTURE_NAMES, decode_cbor, decode_postcard, encode_cbor, encode_postcard, expected_journal,
    run_reference,
};
use steel_core::ethereum::{ETH_SEPOLIA_CHAIN_SPEC, EthEvmInput};

fn json_path(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/steel-core/testdata")
        .join(format!("{name}.json"))
}

#[test]
fn fixtures_match_reference_journal() {
    let update = std::env::var("UPDATE_FIXTURES").is_ok();
    let dir = steel_conformance::fixtures_dir();
    std::fs::create_dir_all(&dir).unwrap();

    for name in FIXTURE_NAMES {
        let input: EthEvmInput = serde_json::from_reader(std::io::BufReader::new(
            std::fs::File::open(json_path(name)).unwrap(),
        ))
        .unwrap();

        // host reference: validate, run the conformance app, take the ABI journal
        let (journal, value) = run_reference(input.clone(), &ETH_SEPOLIA_CHAIN_SPEC).unwrap();
        assert_eq!(
            journal.len(),
            96,
            "{name}: journal must be the 96-byte ABI encoding"
        );

        // the postcard fixture is what every backend's guest consumes
        let postcard = encode_postcard(&input).unwrap();
        let postcard_path = dir.join(format!("{name}.postcard"));
        let journal_path = dir.join(format!("{name}.journal"));
        if update || !postcard_path.exists() {
            std::fs::write(&postcard_path, &postcard).unwrap();
            let hex: String = journal.iter().map(|b| format!("{b:02x}")).collect();
            std::fs::write(&journal_path, format!("{hex}\n")).unwrap();
        }
        assert_eq!(
            std::fs::read(&postcard_path).unwrap(),
            postcard,
            "{name}: postcard fixture is stale (UPDATE_FIXTURES=1)"
        );
        assert_eq!(
            expected_journal(name),
            journal,
            "{name}: expected journal is stale (UPDATE_FIXTURES=1)"
        );

        // the fixture decodes back to the same input and yields the same journal
        let decoded = decode_postcard(&postcard).unwrap();
        let (journal2, value2) = run_reference(decoded, &ETH_SEPOLIA_CHAIN_SPEC).unwrap();
        assert_eq!(
            journal2, journal,
            "{name}: postcard roundtrip changed the journal"
        );
        assert_eq!(
            value2, value,
            "{name}: postcard roundtrip changed the call result"
        );

        // codec swap-ability: CBOR (the production default) gives the same journal too
        let cbor = encode_cbor(&input).unwrap();
        let decoded_cbor = decode_cbor(&cbor).unwrap();
        let (journal3, value3) = run_reference(decoded_cbor, &ETH_SEPOLIA_CHAIN_SPEC).unwrap();
        assert_eq!(
            journal3, journal,
            "{name}: CBOR roundtrip changed the journal"
        );
        assert_eq!(
            value3, value,
            "{name}: CBOR roundtrip changed the call result"
        );
    }
}

/// A negative test for the journal-authentication rule: the **decode** half of a verifier (which
/// just splits the 96-byte commitment off and decodes the tail) happily accepts a *fabricated*
/// tail attached to a real commitment. That is why `Steel.validateCommitment` on its own is not
/// sufficient to trust a journal with a tail — the receipt (seal + imageId) must authenticate
/// the bytes.
///
/// This test documents the hole against the generic [`steel_core::Commitment`] journal framing:
/// the commitment part (the block) is unchanged and passes every check a decode-only consumer
/// would run, and only the receipt distinguishes the forgery from an honest journal.
#[test]
fn fabricated_tail_with_real_commitment_decodes() {
    use alloy_primitives::{B256, U256};
    use alloy_sol_types::SolValue;
    use steel_core::Commitment;

    // an honest journal: a real commitment plus a tail (a flat 3-field tuple here; every
    // tail-bearing Steel journal has the same 96-byte head + `abi_encode_params` tail shape).
    let commitment = Commitment::new(0, 1, B256::repeat_byte(0x11), B256::repeat_byte(0x22));
    let honest_tail = (U256::from(7u64), B256::repeat_byte(0xaa), U256::from(1u64))
        .abi_encode_params()
        .to_vec();
    let mut honest = commitment.abi_encode();
    honest.extend_from_slice(&honest_tail);

    // attacker: reuse the *real* commitment and fabricate a different tail claiming other values.
    let forged_tail = (
        U256::from(999u64),
        B256::repeat_byte(0xbb),
        U256::from(1u64),
    )
        .abi_encode_params()
        .to_vec();
    let mut forged = commitment.abi_encode();
    forged.extend_from_slice(&forged_tail);

    // the decode-only check *passes* on the forgery and sees the attacker's values; nothing in
    // the journal distinguishes it from an honest one. Only the receipt can.
    let decoded_commitment = Commitment::abi_decode(&forged[..96]).expect("commitment decodes");
    assert_eq!(
        decoded_commitment.digest, commitment.digest,
        "forged journal still carries the real commitment"
    );
    let (repo_id, anchor, _): (U256, B256, U256) =
        SolValue::abi_decode_params(&forged[96..]).expect("forged tail decodes");
    assert_eq!(repo_id, U256::from(999u64), "attacker repo id");
    assert_eq!(anchor, B256::repeat_byte(0xbb), "attacker anchor");
    assert_ne!(forged[96..], honest[96..], "tail differs from honest");
}
