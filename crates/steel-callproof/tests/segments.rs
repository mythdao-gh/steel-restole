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

//! Segmentation: partition / validate / show-vs-hide invariants.

use alloy_primitives::{Bytes, keccak256};
use steel_callproof::{CallResult, Segment, SegmentSpan, partition, shown_segment, validate_call};

fn seg(offset: u64, length: u64, hash: [u8; 32], data: &[u8]) -> Segment {
    Segment {
        offset,
        length,
        hash: hash.into(),
        data: Bytes::copy_from_slice(data),
        kind: 0,
    }
}

#[test]
fn partition_shows_named_spans_and_hides_the_gaps() {
    // 36-byte calldata: selector(4) + digest(32)
    let mut data = vec![0u8; 36];
    data[..4].copy_from_slice(&[0x16, 0x26, 0xba, 0x7e]);
    for (i, b) in data[4..].iter_mut().enumerate() {
        *b = i as u8;
    }

    let segs = partition(&data, &[SegmentSpan::new(0, 4)]).unwrap();
    assert_eq!(segs.len(), 2, "selector shown, digest hidden");
    // shown head
    assert_eq!((segs[0].offset, segs[0].length), (0, 4));
    assert_eq!(segs[0].data.as_ref(), &data[..4]);
    assert_eq!(segs[0].hash, keccak256(&data[..4]));
    // hidden tail
    assert_eq!((segs[1].offset, segs[1].length), (4, 32));
    assert!(segs[1].data.is_empty(), "hidden segment carries no bytes");
    assert_eq!(segs[1].hash, keccak256(&data[4..]));
}

#[test]
fn partition_no_reveal_is_one_hidden_segment() {
    let data = b"the whole call stays in-proof".to_vec();
    let segs = partition(&data, &[]).unwrap();
    assert_eq!(segs.len(), 1);
    assert_eq!((segs[0].offset, segs[0].length), (0, data.len() as u64));
    assert!(segs[0].data.is_empty());
    assert_eq!(segs[0].hash, keccak256(&data));
}

#[test]
fn partition_full_reveal_is_one_shown_segment() {
    let data = b"fully shown".to_vec();
    let segs = partition(&data, &[SegmentSpan::new(0, data.len() as u32)]).unwrap();
    assert_eq!(segs.len(), 1);
    assert_eq!(segs[0].data.as_ref(), data.as_slice());
    assert_eq!(segs[0].hash, keccak256(&data));
}

#[test]
fn partition_reveals_three_spans_with_hidden_gaps() {
    // data: [0..10), show [2..4) and [7..9)
    let data: Vec<u8> = (0u8..10).collect();
    let segs = partition(&data, &[SegmentSpan::new(2, 2), SegmentSpan::new(7, 2)]).unwrap();
    // hidden [0,2), shown [2,4), hidden [4,7), shown [7,9), hidden [9,10)
    assert_eq!(segs.len(), 5);
    let expect = [
        (0, 2, false),
        (2, 2, true),
        (4, 3, false),
        (7, 2, true),
        (9, 1, false),
    ];
    for (s, (off, len, shown)) in segs.iter().zip(expect) {
        assert_eq!((s.offset, s.length), (off as u64, len as u64));
        assert_eq!(!s.data.is_empty(), shown, "shown flag at {off}");
        let truth = &data[off as usize..off as usize + len as usize];
        assert_eq!(s.hash, keccak256(truth));
        if shown {
            assert_eq!(s.data.as_ref(), truth);
        } else {
            assert!(s.data.is_empty());
        }
    }
    // the partition covers the whole calldata exactly
    let total: u64 = segs.iter().map(|s| s.length).sum();
    assert_eq!(total, data.len() as u64);
}

#[test]
fn partition_rejects_malformed_spans() {
    let data: Vec<u8> = (0u8..10).collect();
    // empty
    assert!(partition(&data, &[SegmentSpan::new(0, 0)]).is_err());
    // past the end
    assert!(partition(&data, &[SegmentSpan::new(8, 4)]).is_err());
    // overlapping / unsorted
    assert!(partition(&data, &[SegmentSpan::new(4, 4), SegmentSpan::new(2, 4)]).is_err());
    assert!(partition(&data, &[SegmentSpan::new(0, 6), SegmentSpan::new(3, 2)]).is_err());
    // overflow
    assert!(partition(&data, &[SegmentSpan::new(u32::MAX, u32::MAX)]).is_err());
}

fn call_with(segs: Vec<Segment>, call_data_hash: [u8; 32], len: u64) -> CallResult {
    CallResult {
        target: alloy_primitives::Address::ZERO,
        callDataHash: call_data_hash.into(),
        callDataLength: len,
        gasLimit: 1,
        gasUsed: 1,
        success: true,
        returnData: Bytes::new(),
        segments: segs,
    }
}

#[test]
fn validate_call_accepts_a_consistent_hidden_call() {
    let data: Vec<u8> = (0u8..10).collect();
    let segs = partition(&data, &[SegmentSpan::new(2, 2)]).unwrap();
    let c = call_with(segs, keccak256(&data).into(), data.len() as u64);
    validate_call(&c).expect("consistent partition validates");
}

#[test]
fn validate_call_rejects_broken_tables() {
    let data: Vec<u8> = (0u8..10).collect();
    let good = partition(&data, &[SegmentSpan::new(2, 2)]).unwrap();

    // non-contiguous offset
    let mut segs = good.clone();
    segs[1].offset = 5;
    assert!(validate_call(&call_with(segs, keccak256(&data).into(), 10)).is_err());

    // empty segment
    let mut segs = good.clone();
    segs[0].length = 0;
    assert!(validate_call(&call_with(segs, keccak256(&data).into(), 10)).is_err());

    // shown data length disagrees with declared length
    let mut segs = good.clone();
    segs[1].length = 3;
    assert!(validate_call(&call_with(segs, keccak256(&data).into(), 10)).is_err());

    // shown data hash disagrees
    let mut segs = good.clone();
    segs[1].data = Bytes::from_static(b"zzzz");
    assert!(validate_call(&call_with(segs, keccak256(&data).into(), 10)).is_err());

    // the segments do not cover the declared calldata length
    assert!(validate_call(&call_with(good.clone(), keccak256(&data).into(), 11)).is_err());
}

#[test]
fn validate_call_rehashes_fully_shown_calls() {
    let data: Vec<u8> = (0u8..10).collect();
    let segs = partition(&data, &[SegmentSpan::new(0, 10)]).unwrap();
    // good
    validate_call(&call_with(segs.clone(), keccak256(&data).into(), 10)).unwrap();
    // wrong whole-call hash is caught because nothing is hidden
    assert!(
        validate_call(&call_with(segs.clone(), [0u8; 32], 10)).is_err(),
        "a fully-shown call must re-hash to callDataHash"
    );
}

#[test]
fn shown_segment_reads_only_shown_data() {
    let data: Vec<u8> = (0u8..10).collect();
    let segs = partition(&data, &[SegmentSpan::new(2, 2)]).unwrap();
    let c = call_with(segs, keccak256(&data).into(), 10);
    assert_eq!(shown_segment(&c, 1), Some(&data[2..4]));
    assert_eq!(shown_segment(&c, 0), None, "hidden");
    assert_eq!(shown_segment(&c, 99), None, "out of range");
}

/// Emit the pinned cross-language vector: a segmented journal whose bytes the Foundry test
/// `test_CrossLanguage_SegmentedJournal` decodes. Run with `--nocapture` to print the hex.
#[test]
fn cross_language_vector_hex() {
    use alloy_primitives::Address;
    use steel_callproof::{CallOutcome, journal};

    let data = {
        // selector (4 bytes) + argument word (32 bytes)
        let mut v = vec![0x16, 0x26, 0xba, 0x7e];
        v.extend_from_slice(&[0x11u8; 32]);
        v
    };
    let segments = partition(&data, &[SegmentSpan::new(0, 4)]).unwrap();
    let outcome = CallOutcome {
        target: Address::repeat_byte(0xaa),
        call_data_hash: keccak256(&data),
        call_data_length: data.len() as u64,
        gas_limit: 100_000_000,
        gas_used: 21_000,
        success: true,
        return_data: vec![0x16, 0x26, 0xba, 0x7e],
        segments,
    };
    let commitment = steel_core::Commitment::new(
        0,
        7,
        alloy_primitives::B256::repeat_byte(0x22),
        alloy_primitives::B256::repeat_byte(0x33),
    );
    let j = journal(&commitment, &[outcome]);
    println!("VECTOR_HEX={}", alloy_primitives::hex::encode(&j));
}
