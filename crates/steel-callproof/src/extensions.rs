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

//! Extensions to the call-proof: templates (one call shape, many calls), blob calldata, and
//! gzip-compressed blob payloads.
//!
//! ## 1. Templates
//!
//! A [`CallTemplate`] is one call *shape* plus a list of per-instance bindings. Expanding it
//! yields one concrete [`CallRequest`] per instance, so a caller submits one template instead of
//! repeating the target, gas limit and revealed spans for a hundred calls.
//!
//! ## 2. Blobs
//!
//! A call's calldata can draw on an EIP-4844 blob: [`BlobSource`] names a blob (and carries its
//! bytes, or a compressed encoding of them) and the call is executed against a **virtual
//! calldata** — the blob's bytes are spliced into the request's calldata before the EVM sees it.
//! The journal commits the blob's **versioned hash** (`0x01 || sha256(blob)[1:]`) on a segment,
//! so the on-chain verifier can bind the call to the blob the block's blob sidecar committed.
//!
//! ## 3. Compressed blobs
//!
//! Blobs are 131072-byte fixed fields and are mostly zero padding, so a blob's payload is often
//! best transported **gzip**-compressed. [`BlobPayload`] is either raw or gzip; the guest
//! decompresses it (in `no_std`, via `miniz_oxide`) before hashing and splicing. The journal
//! records which encoding was used, so the verifier knows what the versioned hash commits to.

use alloy_primitives::{Address, B256, Bytes, keccak256};
use serde::{Deserialize, Serialize};

use crate::{CallRequest, Segment, SegmentSpan};

/// A call's blob binding: which blob, and its bytes (raw or compressed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobSource {
    /// The blob index in the block's blob sidecar (informational; the binding is by hash).
    pub index: u64,
    /// The blob's payload, as transported.
    pub payload: BlobPayload,
}

/// The blob payload encoding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlobPayload {
    /// The blob's bytes as-is.
    Raw(Vec<u8>),
    /// The blob's bytes, gzip-compressed (magic `1f 8b`).
    Gzip(Vec<u8>),
}

impl BlobPayload {
    /// The decompressed blob bytes.
    ///
    /// A `Gzip` payload is inflated with `miniz_oxide` (no_std + alloc); a payload that is not
    /// valid gzip is an error, not a silent fallback.
    pub fn decode(self) -> Result<Vec<u8>, String> {
        match self {
            Self::Raw(bytes) => Ok(bytes),
            Self::Gzip(bytes) => gzip_decompress(&bytes),
        }
    }

    /// The wire encoding tag (`0 = raw`, `1 = gzip`), recorded in the journal segment.
    pub fn kind(&self) -> BlobEncoding {
        match self {
            Self::Raw(_) => BlobEncoding::Raw,
            Self::Gzip(_) => BlobEncoding::Gzip,
        }
    }
}

/// The blob encoding recorded in a journal segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum BlobEncoding {
    /// The segment's bytes are not a blob at all (ordinary calldata).
    None = 0,
    /// The blob's bytes were transported raw.
    Raw = 1,
    /// The blob's bytes were transported gzip-compressed.
    Gzip = 2,
}

impl BlobEncoding {
    /// From a journal `Segment.kind` byte.
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Raw),
            2 => Some(Self::Gzip),
            _ => None,
        }
    }

    /// The journal `Segment.kind` byte.
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// Inflate a gzip payload to its raw bytes.
///
/// Uses `miniz_oxide::inflate::decompress_to_vec_with_limit` with a bounded output (max 1 MiB,
/// comfortably above one EIP-4844 blob's 131072 bytes) so a hostile payload cannot exhaust the
/// guest.
pub fn gzip_decompress(gz: &[u8]) -> Result<Vec<u8>, String> {
    // gzip framing: magic 1f 8b, then the deflate stream. `miniz_oxide` inflates the raw deflate
    // stream, so strip the 10-byte header and the 8-byte trailer.
    if gz.len() < 18 || gz[0] != 0x1f || gz[1] != 0x8b {
        return Err("not a gzip payload".to_owned());
    }
    // FLG byte: FEXTRA/FNAME/FCOMMENT/FHCRC may lengthen the header. Parse them.
    let mut off = 10usize;
    let flg = gz[3];
    if flg & 0x04 != 0 {
        // FEXTRA
        if gz.len() < off + 2 {
            return Err("truncated gzip FEXTRA".to_owned());
        }
        let xlen = u16::from_le_bytes([gz[off], gz[off + 1]]) as usize;
        off += 2 + xlen;
    }
    if flg & 0x08 != 0 {
        // FNAME, zero-terminated
        while off < gz.len() && gz[off] != 0 {
            off += 1;
        }
        off += 1;
    }
    if flg & 0x10 != 0 {
        // FCOMMENT, zero-terminated
        while off < gz.len() && gz[off] != 0 {
            off += 1;
        }
        off += 1;
    }
    if flg & 0x02 != 0 {
        // FHCRC
        off += 2;
    }
    if off > gz.len() || gz.len() < off + 8 {
        return Err("truncated gzip payload".to_owned());
    }
    let deflate = &gz[off..gz.len() - 8];
    miniz_oxide::inflate::decompress_to_vec_with_limit(deflate, 1 << 20)
        .map_err(|e| format!("gzip inflate failed: {e:?}"))
}

/// A blob's versioned hash: `0x01 || sha256(blob)[1:]` (EIP-4844).
pub fn versioned_hash(blob: &[u8]) -> B256 {
    use sha2::{Digest, Sha256};
    let mut h: [u8; 32] = Sha256::digest(blob).into();
    h[0] = 0x01;
    h.into()
}

/// A call *shape* plus the per-instance values that fill it.
///
/// The request carries `prefix` (fixed calldata), a list of [`TemplateSlot`]s (the byte spans the
/// per-instance values replace), and the [`instances`]: each instance supplies one value per slot.
/// Expansion produces one concrete [`CallRequest`] per instance, in order; the reveal spans are
/// applied to each expanded call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallTemplate {
    /// The call target (the same for every instance).
    pub target: Address,
    /// Fixed calldata bytes before the slots are spliced.
    pub prefix: Vec<u8>,
    /// Where each instance's value goes: a span of `prefix` that the value replaces (the value
    /// may differ in length from the slot; the expansion splices it in place).
    pub slots: Vec<TemplateSlot>,
    /// The gas limit given to every expanded call.
    pub gas_limit: u64,
    /// Reveal spans applied to every expanded call.
    #[serde(default)]
    pub reveal: Vec<SegmentSpan>,
    /// The per-instance values: one entry per expanded call, each a list of values (one per slot).
    pub instances: Vec<Vec<Vec<u8>>>,
}

/// One splice point in a template's `prefix`: a byte span that a per-instance value replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateSlot {
    /// Byte offset into `prefix`.
    pub offset: u32,
    /// Byte length of the span replaced.
    pub length: u32,
}

impl TemplateSlot {
    /// Convenience constructor.
    pub fn new(offset: u32, length: u32) -> Self {
        Self { offset, length }
    }
}

/// Expand a template into one concrete [`CallRequest`] per instance.
///
/// Slots must be sorted, non-overlapping and within `prefix`. Each instance must supply exactly
/// one value per slot. The result is ordered: instance 0, then 1, ...
pub fn expand_template(t: &CallTemplate) -> Result<Vec<CallRequest>, String> {
    // validate slot ordering
    let mut cursor = 0usize;
    for (i, slot) in t.slots.iter().enumerate() {
        let start = slot.offset as usize;
        let end = start
            .checked_add(slot.length as usize)
            .ok_or_else(|| format!("slot {i}: offset+length overflows"))?;
        if start < cursor {
            return Err(format!(
                "slot {i}: unsorted or overlapping (offset {start}, cursor {cursor})"
            ));
        }
        if end > t.prefix.len() {
            return Err(format!(
                "slot {i}: span [{start}, {end}) past the prefix end ({})",
                t.prefix.len()
            ));
        }
        cursor = end;
    }

    let mut out = Vec::with_capacity(t.instances.len());
    for (inst_i, values) in t.instances.iter().enumerate() {
        if values.len() != t.slots.len() {
            return Err(format!(
                "instance {inst_i}: {} values for {} slots",
                values.len(),
                t.slots.len()
            ));
        }
        // build the calldata: prefix with each slot's span replaced by the instance's value
        let mut data = Vec::with_capacity(t.prefix.len());
        let mut at = 0usize;
        for (slot, value) in t.slots.iter().zip(values) {
            let start = slot.offset as usize;
            data.extend_from_slice(&t.prefix[at..start]);
            data.extend_from_slice(value);
            at = start + slot.length as usize;
        }
        data.extend_from_slice(&t.prefix[at..]);
        out.push(CallRequest {
            target: t.target,
            data,
            gas_limit: t.gas_limit,
            reveal: t.reveal.clone(),
            blob: None,
        });
    }
    Ok(out)
}

/// Expand every template in `templates`, appending to `calls`.
pub fn expand_all(templates: &[CallTemplate], calls: &mut Vec<CallRequest>) -> Result<(), String> {
    for (i, t) in templates.iter().enumerate() {
        let expanded = expand_template(t).map_err(|e| format!("template {i}: {e}"))?;
        calls.extend(expanded);
    }
    Ok(())
}

/// Splice a blob's bytes into a call's calldata ("virtual calldata"): `prefix || blob`.
///
/// The blob is bound by its **versioned hash**, which is recorded on a journal segment. The
/// caller passes the blob's decoded bytes; the returned calldata is what the EVM runs.
pub fn virtual_calldata(prefix: &[u8], blob: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(prefix.len() + blob.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(blob);
    out
}

/// Build the blob segment for a call: a single segment covering the blob's bytes, hashed by its
/// **versioned hash** and marked with the payload encoding.
///
/// `offset` is where the blob starts within the call's calldata (i.e. `prefix.len()`).
pub fn blob_segment(offset: u64, blob: &[u8], encoding: BlobEncoding) -> Segment {
    Segment {
        offset,
        length: blob.len() as u64,
        hash: versioned_hash(blob),
        data: Bytes::new(), // a blob is kept in-proof; the versioned hash is the commitment
        kind: encoding.to_u8(),
    }
}

/// Verify a blob against a committed versioned hash (EIP-4844).
pub fn check_versioned_hash(blob: &[u8], expected: B256) -> Result<(), String> {
    let actual = versioned_hash(blob);
    if actual != expected {
        return Err(format!(
            "blob versioned hash {actual} does not match the committed {expected}"
        ));
    }
    Ok(())
}

/// The keccak256 content hash of a blob's bytes (the value blohard's `Post.contentHash` carries).
pub fn blob_content_hash(blob: &[u8]) -> B256 {
    keccak256(blob)
}
