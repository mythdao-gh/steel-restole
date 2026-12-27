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

//! Extensions: call templates (one shape, many calls), blob calldata (virtual calldata), and
//! gzip-compressed blob payloads.

use alloy_primitives::{Address, B256, Bytes, Log, keccak256};
use steel_callproof::{
    BlobEncoding, BlobPayload, BlobSource, CallRequest, CallTemplate, SegmentSpan, TemplateSlot,
    blob_content_hash, blob_segment, check_versioned_hash, expand_all, expand_template,
    gzip_decompress, partition, validate_call, versioned_hash, virtual_calldata,
};

// ---- 1. templates ------------------------------------------------------------------------

/// One template shape, three instances: `transfer(address,uint256)` with the recipient spliced.
#[test]
fn template_expands_one_shape_into_many_calls() {
    // prefix: selector(4) + 0x00..00 placeholder for one address (32) + amount (32)
    let mut prefix = vec![0xa9, 0x05, 0x9c, 0xbb]; // transfer(address,uint256)
    prefix.extend_from_slice(&[0u8; 32]); // recipient slot
    prefix.extend_from_slice(&[0u8; 32]); // amount slot

    let t = CallTemplate {
        target: Address::repeat_byte(0xaa),
        prefix,
        slots: vec![TemplateSlot::new(4, 32), TemplateSlot::new(36, 32)],
        gas_limit: 100_000,
        reveal: vec![SegmentSpan::new(0, 4)],
        instances: vec![
            vec![vec![0x11u8; 32], vec![0x01u8; 32]],
            vec![vec![0x22u8; 32], vec![0x02u8; 32]],
            vec![vec![0x33u8; 32], vec![0x03u8; 32]],
        ],
    };

    let calls = expand_template(&t).unwrap();
    assert_eq!(calls.len(), 3, "one call per instance");
    for (i, c) in calls.iter().enumerate() {
        assert_eq!(c.target, t.target);
        assert_eq!(c.gas_limit, t.gas_limit);
        assert_eq!(c.reveal, t.reveal);
        assert_eq!(c.data[..4], [0xa9, 0x05, 0x9c, 0xbb], "selector preserved");
        let byte = 0x11 * (i as u8 + 1);
        assert_eq!(&c.data[4..36], &[byte; 32], "recipient slot {i}");
        assert_eq!(&c.data[36..68], &[i as u8 + 1; 32], "amount slot {i}");
    }
}

#[test]
fn template_expansion_is_deterministic_and_ordered() {
    let t = CallTemplate {
        target: Address::ZERO,
        prefix: vec![0xde, 0xad, 0, 0, 0xbe, 0xef],
        slots: vec![TemplateSlot::new(2, 2)],
        gas_limit: 1,
        reveal: vec![],
        instances: vec![vec![vec![0x01, 0x02]], vec![vec![0x03, 0x04]]],
    };
    let a = expand_template(&t).unwrap();
    assert_eq!(a[0].data, vec![0xde, 0xad, 0x01, 0x02, 0xbe, 0xef]);
    assert_eq!(a[1].data, vec![0xde, 0xad, 0x03, 0x04, 0xbe, 0xef]);
}

#[test]
fn template_expansion_tolerates_variable_length_values() {
    // a slot may be replaced by a value of a different length (e.g. a short selector)
    let t = CallTemplate {
        target: Address::ZERO,
        prefix: vec![0x00, 0x00, 0xaa, 0xbb],
        slots: vec![TemplateSlot::new(0, 2)],
        gas_limit: 1,
        reveal: vec![],
        instances: vec![vec![vec![0x11, 0x22, 0x33]]],
    };
    let c = expand_template(&t).unwrap();
    assert_eq!(c[0].data, vec![0x11, 0x22, 0x33, 0xaa, 0xbb]);
}

#[test]
fn template_expansion_rejects_bad_shapes() {
    // slot past the end
    let bad = CallTemplate {
        target: Address::ZERO,
        prefix: vec![0u8; 4],
        slots: vec![TemplateSlot::new(2, 4)],
        gas_limit: 1,
        reveal: vec![],
        instances: vec![vec![vec![0u8; 4]]],
    };
    assert!(expand_template(&bad).is_err());

    // wrong number of values for the slots
    let bad = CallTemplate {
        target: Address::ZERO,
        prefix: vec![0u8; 4],
        slots: vec![TemplateSlot::new(0, 2)],
        gas_limit: 1,
        reveal: vec![],
        instances: vec![vec![]],
    };
    assert!(expand_template(&bad).is_err());

    // overlapping slots
    let bad = CallTemplate {
        target: Address::ZERO,
        prefix: vec![0u8; 8],
        slots: vec![TemplateSlot::new(0, 4), TemplateSlot::new(2, 4)],
        gas_limit: 1,
        reveal: vec![],
        instances: vec![vec![vec![0u8; 4], vec![0u8; 4]]],
    };
    assert!(expand_template(&bad).is_err());
}

#[test]
fn expand_all_appends_in_order() {
    let t1 = CallTemplate {
        target: Address::repeat_byte(1),
        prefix: vec![0xaa],
        slots: vec![],
        gas_limit: 1,
        reveal: vec![],
        instances: vec![vec![], vec![]],
    };
    let t2 = CallTemplate {
        target: Address::repeat_byte(2),
        prefix: vec![0xbb],
        slots: vec![],
        gas_limit: 1,
        reveal: vec![],
        instances: vec![vec![]],
    };
    let mut calls = vec![CallRequest::hidden(Address::ZERO, vec![0xcc], 1)];
    expand_all(&[t1, t2], &mut calls).unwrap();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0].data, vec![0xcc], "pre-existing call stays first");
    assert_eq!(calls[1].target, Address::repeat_byte(1));
    assert_eq!(calls[2].target, Address::repeat_byte(1));
    assert_eq!(calls[3].target, Address::repeat_byte(2));
}

// ---- 2. blobs ----------------------------------------------------------------------------

/// A blob's versioned hash is `0x01 || sha256(blob)[1:]`.
#[test]
fn versioned_hash_matches_eip4844() {
    let blob = vec![0u8; 131072];
    let vh = versioned_hash(&blob);
    assert_eq!(vh[0], 0x01, "version byte");
    // recompute independently
    use sha2::{Digest, Sha256};
    let mut expect: [u8; 32] = Sha256::digest(&blob).into();
    expect[0] = 0x01;
    assert_eq!(vh.as_slice(), &expect);
    check_versioned_hash(&blob, vh).unwrap();
    check_versioned_hash(&blob, B256::ZERO).unwrap_err();
}

/// Virtual calldata is `prefix || blob`.
#[test]
fn virtual_calldata_splices_blob_after_prefix() {
    let prefix = vec![0xaa, 0xbb];
    let blob = vec![0x01, 0x02, 0x03];
    assert_eq!(
        virtual_calldata(&prefix, &blob),
        vec![0xaa, 0xbb, 0x01, 0x02, 0x03]
    );
}

/// A blob segment commits the versioned hash (not keccak) and the transport encoding.
#[test]
fn blob_segment_commits_versioned_hash_and_encoding() {
    let blob = vec![0x42u8; 1024];
    let seg = blob_segment(4, &blob, BlobEncoding::Raw);
    assert_eq!(seg.offset, 4);
    assert_eq!(seg.length, 1024);
    assert_eq!(
        seg.hash,
        versioned_hash(&blob),
        "versioned hash, not keccak"
    );
    assert_eq!(seg.kind, BlobEncoding::Raw.to_u8());
    assert!(seg.data.is_empty(), "a blob is kept in-proof");

    let gz = blob_segment(0, &blob, BlobEncoding::Gzip);
    assert_eq!(gz.kind, BlobEncoding::Gzip.to_u8());
}

/// A call whose calldata is a blob: the segment table covers prefix + blob, with the blob segment
/// hashed by its versioned hash.
#[test]
fn blob_call_segments_validate() {
    let prefix = vec![0xaa, 0xbb, 0xcc, 0xdd];
    let blob = vec![0x11u8; 256];
    // prefix partition: whole prefix hidden + blob segment
    let mut segs = partition(&prefix, &[]).unwrap();
    segs.push(blob_segment(prefix.len() as u64, &blob, BlobEncoding::Raw));
    let combined = virtual_calldata(&prefix, &blob);

    let c = steel_callproof::CallResult {
        target: Address::repeat_byte(0xaa),
        callDataHash: keccak256(&combined),
        callDataLength: combined.len() as u64,
        gasLimit: 100_000,
        gasUsed: 3_000,
        success: true,
        returnData: Bytes::new(),
        segments: segs,
    };
    validate_call(&c).expect("blob call segment table validates");
}

// ---- 3. gzip -----------------------------------------------------------------------------

#[test]
fn gzip_roundtrip_and_rejects_garbage() {
    // use miniz_oxide to produce a gzip payload (host-side; the guest only inflates)
    let blob: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    let gz = miniz_oxide::deflate::compress_to_vec(&blob, 6);
    // build a gzip container: 1f 8b 08 00 + mtime + xfl + os, then deflate, then crc32 + isize
    let mut payload = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff];
    payload.extend_from_slice(&gz);
    let crc = crc32(&blob);
    payload.extend_from_slice(&crc.to_le_bytes());
    payload.extend_from_slice(&(blob.len() as u32).to_le_bytes());

    let out = gzip_decompress(&payload).unwrap();
    assert_eq!(out, blob, "gzip inflate must recover the blob bytes");

    // a gzip payload through BlobPayload::decode
    let decoded = BlobPayload::Gzip(payload.clone()).decode().unwrap();
    assert_eq!(decoded, blob);
    assert_eq!(BlobPayload::Gzip(vec![]).kind(), BlobEncoding::Gzip);
    assert_eq!(BlobPayload::Raw(vec![1]).kind(), BlobEncoding::Raw);

    // not gzip at all
    assert!(gzip_decompress(&[0u8; 64]).is_err());
    // truncated
    assert!(gzip_decompress(&payload[..12]).is_err());
}

/// A content hash of a blob is the keccak of its bytes (blohard's `Post.contentHash`).
#[test]
fn blob_content_hash_is_keccak_of_blob() {
    let blob = vec![0x7fu8; 100];
    assert_eq!(blob_content_hash(&blob), keccak256(&blob));
}

/// crc32 helper for building gzip containers in tests (the same polynomial gzip uses).
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

// ---- blob calls through a mock guest environment -----------------------------------------

/// A minimal `SteelGuestEnv` that records the calldata it was asked to run and returns it.
/// Used to prove the blob splice reaches the EVM exactly as `prefix || blob`.
struct EchoEnv {
    seen: Vec<Vec<u8>>,
}

impl steel_core::SteelGuestEnv for EchoEnv {
    fn call<S: alloy_sol_types::SolCall>(
        &mut self,
        _address: Address,
        _call: &S,
    ) -> Result<S::Return, steel_core::ethereum::EthCallError> {
        unimplemented!("raw calls only")
    }

    fn call_raw(
        &mut self,
        _address: Address,
        data: Bytes,
        _gas_limit: u64,
    ) -> Result<steel_core::CallOutcome, steel_core::ethereum::EthCallError> {
        self.seen.push(data.to_vec());
        Ok(steel_core::CallOutcome {
            success: true,
            gas_used: 1234,
            return_data: Bytes::from(data.to_vec()),
        })
    }

    fn logs(
        &mut self,
        _filter: alloy_rpc_types::Filter,
    ) -> Result<Vec<Log>, steel_core::oracle::OracleError> {
        Ok(Vec::new())
    }
}

#[test]
fn blob_call_splices_virtual_calldata_and_commits_versioned_hash() {
    use steel_callproof::{CallRequest, call_proof};

    let prefix = vec![0xaa, 0xbb, 0xcc, 0xdd];
    let blob = vec![0x99u8; 4096];
    let vh = versioned_hash(&blob);
    let req = CallRequest::with_blob(
        Address::repeat_byte(0x11),
        prefix.clone(),
        BlobSource {
            index: 0,
            payload: BlobPayload::Raw(blob.clone()),
        },
        100_000,
        Vec::new(),
    );

    let mut env = EchoEnv { seen: Vec::new() };
    let outcomes = call_proof(&mut env, &[req]).unwrap();
    assert_eq!(outcomes.len(), 1);

    // the EVM saw prefix || blob
    let expect = virtual_calldata(&prefix, &blob);
    assert_eq!(env.seen[0], expect, "virtual calldata reaches the EVM");
    assert_eq!(outcomes[0].call_data_length, expect.len() as u64);
    assert_eq!(outcomes[0].call_data_hash, keccak256(&expect));

    // the segment table covers the whole calldata, with the blob segment versioned-hashed
    assert_eq!(outcomes[0].segments.len(), 2, "prefix hidden + blob");
    let blob_seg = &outcomes[0].segments[1];
    assert_eq!(blob_seg.offset, prefix.len() as u64);
    assert_eq!(blob_seg.length, blob.len() as u64);
    assert_eq!(blob_seg.hash, vh);
    assert_eq!(blob_seg.kind, BlobEncoding::Raw.to_u8());
    assert!(blob_seg.data.is_empty(), "blob stays in-proof");
}

#[test]
fn gzip_blob_call_is_inflated_before_splicing() {
    use steel_callproof::{BlobPayload, call_proof};

    // build a gzip container for a blob payload
    let blob: Vec<u8> = (0..1024).map(|i| (i % 7) as u8).collect();
    let deflated = miniz_oxide::deflate::compress_to_vec(&blob, 6);
    let mut gz = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff];
    gz.extend_from_slice(&deflated);
    gz.extend_from_slice(&0u32.to_le_bytes()); // crc (ignored by inflate)
    gz.extend_from_slice(&(blob.len() as u32).to_le_bytes());

    let req = CallRequest::with_blob(
        Address::repeat_byte(0x22),
        vec![0xde, 0xad],
        BlobSource {
            index: 1,
            payload: BlobPayload::Gzip(gz),
        },
        50_000,
        Vec::new(),
    );
    let mut env = EchoEnv { seen: Vec::new() };
    let outcomes = call_proof(&mut env, &[req]).unwrap();
    assert_eq!(
        env.seen[0],
        virtual_calldata(&[0xde, 0xad], &blob),
        "gzip inflated then spliced"
    );
    let blob_seg = &outcomes[0].segments[1];
    assert_eq!(
        blob_seg.hash,
        versioned_hash(&blob),
        "versioned hash of the inflated blob"
    );
    assert_eq!(blob_seg.kind, BlobEncoding::Gzip.to_u8());
}
