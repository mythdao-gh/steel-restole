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

//! Call-proof utility: prove that a set of EVM calls, made against the state of a committed
//! block, returned exactly these values — with an **arbitrary gas limit** per call.
//!
//! This is a real, reusable guest app (not an example). A consumer contract that needs heavy
//! verification itself (expanding batches, expensive signature schemes, nested proof
//! verification, …) cannot afford to run those calls in a transaction's own gas budget. A
//! call-proof moves the calls *into* a zkVM guest, where the gas limit is unbounded by any block
//! (the Osaka EIP-7825 per-transaction cap is lifted for these calls), and the contract then
//! checks in O(1) that the guest executed them:
//!
//! ```text
//! receipt   ⇒ these journal bytes are the guest's output for `imageId`
//! commitment ⇒ that output's block is a real recent block on this chain (Steel.sol)
//! ```
//!
//! # Segmented calldata: show some segments, keep the rest in-proof
//!
//! A call's calldata is often far larger than the part a consumer needs to see. The motivating
//! case is ERC-1271 (`isValidSignature(bytes32,bytes)`): the consumer needs the digest and the
//! magic return value, but the signature can be kilobytes (a WOTS+C signature, or a nested proof
//! blob), and putting it on chain costs 16 gas per non-zero byte in calldata *plus* the journal
//! size for the receipt.
//!
//! So a request may name **segments** of a call's calldata to *show* in the journal
//! ([`CallRequest::reveal`]). The guest partitions the calldata at exactly those spans: each
//! named span is committed **with its bytes** (visible to the on-chain verifier), and the gaps
//! between them are committed **by hash only** (kept in-proof). Every segment carries its
//! offset, length and `keccak256` hash, the segments are contiguous and cover the whole
//! calldata, and a fully-revealed call is re-checked against its `callDataHash`.
//!
//! The consumer can then require a call by a *segment* — e.g. "`signer` was called with segment
//! 0 = `abi.encodeWithSelector(isValidSignature, digest)`, succeeded, and returned the magic
//! value" — without ever seeing the signature. Because one journal may carry many such calls,
//! that also **aggregates signatures**: one receipt attests N signature verifications, each of
//! which was checked in-proof with its full-size signature, while the chain pays only for N
//! exposed heads.
//!
//! Note that hiding a segment does not weaken the binding: the zkVM receipt authenticates the
//! journal (image ⇒ these exact segment hashes), and the guest's code is what splits the
//! calldata and runs the call, so a hidden segment's hash is the digest of the very bytes the
//! guest passed to the EVM.
//!
//! # Journal
//!
//! `commitment.abi_encode() (96 bytes) || abi_encode_params(CallResult[])`, where
//!
//! ```solidity
//! struct Segment {
//!     uint64 offset;       // byte offset within the calldata
//!     uint64 length;       // byte length
//!     bytes32 hash;        // keccak256(data) — or, when hidden, keccak256(the hidden bytes)
//!     bytes data;          // the shown bytes; empty when the segment is kept in-proof
//! }
//!
//! struct CallResult {
//!     address target;      // call target
//!     bytes32 callDataHash; // keccak256(calldata) — binds the whole call
//!     uint64 callDataLength;
//!     uint64 gasLimit;     // the gas limit the guest gave the call
//!     uint64 gasUsed;      // the gas the call actually used
//!     bool success;        // false for a revert or a halt (out-of-gas)
//!     bytes returnData;    // the return (or revert) data; empty for a halt
//!     Segment[] segments;  // the ordered partition of the calldata (shown + in-proof)
//! }
//! ```
//!
//! # Authenticating the journal: the commitment is NOT enough
//!
//! The 96-byte commitment binds the *block*; the tail carries the call results. Since a journal
//! arrives as calldata, a verifier that only calls `Steel.validateCommitment` would accept a
//! fabricated tail. The zkVM receipt (`seal` + `imageId`) must authenticate the journal bytes
//! first, then the commitment authenticates the block. See `PORTING.md` §3 and `VENDORED.md`.
//! The Solidity half of this utility is in `contracts/src/CallProof.sol`.

pub mod extensions;

pub use extensions::{
    BlobEncoding, BlobPayload, BlobSource, CallTemplate, TemplateSlot, blob_content_hash,
    blob_segment, check_versioned_hash, expand_all, expand_template, gzip_decompress,
    versioned_hash, virtual_calldata,
};

use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_sol_types::{SolValue, sol};
use steel_core::SteelGuestEnv;
use steel_core::ethereum::EthChainSpec;
use steel_core::oracle::OracleBlockId;

sol! {
    /// One segment of a call's calldata: either shown (`data` present) or kept in-proof
    /// (`data` empty, `hash` only). Mirrored in `contracts/src/CallProof.sol`.
    #[derive(Debug, PartialEq, Eq)]
    struct Segment {
        uint64 offset;
        uint64 length;
        bytes32 hash;
        bytes data;
        /// 0 = ordinary calldata, 1 = blob transported raw, 2 = blob transported gzip
        uint8 kind;
    }

    /// One call outcome, mirrored in `contracts/src/CallProof.sol`.
    ///
    /// Field order and types are the ABI contract with the Solidity decoder (`CallProof`).
    /// Appending/inserting/reordering fields is a joint edit with the Solidity side.
    #[derive(Debug, PartialEq, Eq)]
    struct CallResult {
        address target;
        bytes32 callDataHash;
        uint64 callDataLength;
        uint64 gasLimit;
        uint64 gasUsed;
        bool success;
        bytes returnData;
        Segment[] segments;
    }
}

/// A byte span of a call's calldata that the journal **shows**.
///
/// The spans named here become the revealed segments; the gaps between them become hidden
/// segments. Spans must be sorted, non-empty, non-overlapping and within the calldata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SegmentSpan {
    /// Byte offset into the calldata.
    pub offset: u32,
    /// Byte length of the span (must be non-zero).
    pub length: u32,
}

impl SegmentSpan {
    /// Convenience constructor.
    pub fn new(offset: u32, length: u32) -> Self {
        Self { offset, length }
    }
}

/// A single call the guest must execute and prove.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CallRequest {
    /// The call target.
    pub target: Address,
    /// The calldata.
    pub data: Vec<u8>,
    /// The gas limit to give the call. `eth_call` semantics: arbitrary, not bounded by a block.
    pub gas_limit: u64,
    /// Byte spans of `data` to **show** in the journal. Everything not named here is committed
    /// by hash only (kept in-proof). Empty means "show nothing".
    #[serde(default)]
    pub reveal: Vec<SegmentSpan>,
    /// An optional EIP-4844 blob whose bytes are spliced into the calldata (virtual calldata).
    /// When present, the call is executed with `data || blob_bytes` and the blob's versioned hash
    /// is committed on a journal segment.
    #[serde(default)]
    pub blob: Option<BlobSource>,
}

impl CallRequest {
    /// A call that shows nothing (the whole calldata is kept in-proof as one segment).
    pub fn hidden(target: Address, data: Vec<u8>, gas_limit: u64) -> Self {
        Self {
            target,
            data,
            gas_limit,
            reveal: Vec::new(),
            blob: None,
        }
    }

    /// A call whose calldata is `prefix || blob` (virtual calldata): the blob's versioned hash
    /// is committed on a journal segment. `reveal` spans apply to the combined calldata.
    pub fn with_blob(
        target: Address,
        prefix: Vec<u8>,
        blob: BlobSource,
        gas_limit: u64,
        reveal: Vec<SegmentSpan>,
    ) -> Self {
        Self {
            target,
            data: prefix,
            gas_limit,
            reveal,
            blob: Some(blob),
        }
    }

    /// A call that shows the given spans of its calldata.
    pub fn revealed(
        target: Address,
        data: Vec<u8>,
        gas_limit: u64,
        reveal: Vec<SegmentSpan>,
    ) -> Self {
        Self {
            target,
            data,
            gas_limit,
            reveal,
            blob: None,
        }
    }
}

/// The guest request the host passes to a call-proof guest.
///
/// The guest reads this over the VM's native input channel, opens the state oracle for `block`,
/// runs [`call_proof`] against the recording environment and again against the validated
/// environment, and commits `commitment.abi_encode() || abi_encode_params(results)`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CallProofRequest {
    /// The chain the guest validates against (`EthChainSpec::from_chain_id`).
    pub chain_id: u64,
    /// The block whose state the calls are made against.
    pub block: OracleBlockId,
    /// The calls to execute, in order.
    pub calls: Vec<CallRequest>,
    /// Call templates: one shape, many instances. Expanded (in this order, after `calls`) into
    /// concrete calls before execution, so a caller submits one template for a hundred calls.
    #[serde(default)]
    pub templates: Vec<CallTemplate>,
}

impl CallProofRequest {
    /// Resolves the request's chain spec.
    pub fn chain_spec(&self) -> Option<&'static EthChainSpec> {
        EthChainSpec::from_chain_id(self.chain_id)
    }
}

/// One proven call outcome (the Rust mirror of the Solidity [`CallResult`] struct).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallOutcome {
    /// The call target.
    pub target: Address,
    /// `keccak256(calldata)`.
    pub call_data_hash: B256,
    /// The full calldata length.
    pub call_data_length: u64,
    /// The gas limit given to the call.
    pub gas_limit: u64,
    /// The gas the call used.
    pub gas_used: u64,
    /// Whether the call succeeded (a revert or halt is `false`).
    pub success: bool,
    /// The return (or revert) data; empty for a halt.
    pub return_data: Vec<u8>,
    /// The ordered partition of the calldata into shown and in-proof segments.
    pub segments: Vec<Segment>,
}

impl From<CallOutcome> for CallResult {
    fn from(o: CallOutcome) -> Self {
        Self {
            target: o.target,
            callDataHash: o.call_data_hash,
            callDataLength: o.call_data_length,
            gasLimit: o.gas_limit,
            gasUsed: o.gas_used,
            success: o.success,
            returnData: o.return_data.into(),
            segments: o.segments,
        }
    }
}

/// Splits `data` into the ordered, contiguous partition described by `reveal`.
///
/// Each named span becomes a **shown** segment carrying its bytes; each gap between spans (and
/// before the first / after the last) becomes a **hidden** segment carrying only its hash. The
/// segments always cover `[0, data.len())` exactly.
///
/// Returns an error when a span is empty, out of bounds, unsorted, or overlapping.
pub fn partition(data: &[u8], reveal: &[SegmentSpan]) -> Result<Vec<Segment>, String> {
    let len = data.len();
    let mut out: Vec<Segment> = Vec::new();
    let mut cursor: usize = 0;

    for (i, span) in reveal.iter().enumerate() {
        let start = span.offset as usize;
        let end = start
            .checked_add(span.length as usize)
            .ok_or_else(|| format!("reveal[{i}]: offset+length overflows"))?;
        if span.length == 0 {
            return Err(format!("reveal[{i}]: empty span at offset {start}"));
        }
        if end > len {
            return Err(format!(
                "reveal[{i}]: span [{start}, {end}) is past the calldata end ({len})"
            ));
        }
        if start < cursor {
            return Err(format!(
                "reveal[{i}]: span [{start}, {end}) is unsorted or overlaps the previous span (cursor {cursor})"
            ));
        }
        // the gap before this span is a hidden segment
        if start > cursor {
            out.push(hidden_segment(&data[cursor..start], cursor)?);
        }
        // the named span itself is shown
        out.push(Segment {
            offset: cursor_offset(start),
            length: span.length as u64,
            hash: alloy_primitives::keccak256(&data[start..end]),
            data: Bytes::copy_from_slice(&data[start..end]),
            kind: BlobEncoding::None.to_u8(),
        });
        cursor = end;
    }
    // the tail after the last span is hidden
    if cursor < len {
        out.push(hidden_segment(&data[cursor..], cursor)?);
    }
    Ok(out)
}

fn cursor_offset(cursor: usize) -> u64 {
    cursor as u64
}

fn hidden_segment(bytes: &[u8], offset: usize) -> Result<Segment, String> {
    Ok(Segment {
        offset: cursor_offset(offset),
        length: bytes.len() as u64,
        hash: alloy_primitives::keccak256(bytes),
        data: Bytes::new(),
        kind: BlobEncoding::None.to_u8(),
    })
}

/// Errors from building a call-proof journal.
#[derive(Debug)]
pub enum CallProofError {
    /// A `reveal` span (or the resulting partition) is malformed.
    Segment(String),
    /// The EVM call itself failed at the environment level (not a revert/halt, which are
    /// recorded as `success == false`).
    Eth(steel_core::ethereum::EthCallError),
}

impl core::fmt::Display for CallProofError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Segment(msg) => write!(f, "invalid reveal spans: {msg}"),
            Self::Eth(e) => write!(f, "call failed: {e}"),
        }
    }
}

impl core::error::Error for CallProofError {}

impl From<steel_core::ethereum::EthCallError> for CallProofError {
    fn from(e: steel_core::ethereum::EthCallError) -> Self {
        Self::Eth(e)
    }
}

impl From<String> for CallProofError {
    fn from(s: String) -> Self {
        Self::Segment(s)
    }
}

/// Executes `calls` against `env`, returning the proven outcomes.
///
/// Run it twice per guest run — once against the recording oracle environment and once against
/// the validated environment — and assert the two results agree (the guest's job; see the
/// backend guest binaries).
///
/// Each call's `reveal` spans are validated first; a malformed request is an error, not a
/// silently different journal.
pub fn call_proof<E: SteelGuestEnv>(
    env: &mut E,
    calls: &[CallRequest],
) -> Result<Vec<CallOutcome>, CallProofError> {
    let mut out = Vec::with_capacity(calls.len());
    for call in calls {
        out.push(call_one(env, call)?);
    }
    Ok(out)
}

/// Expand a request's templates into concrete calls and run them all (calls first, then each
/// template's instances in order). This is the entry point a guest uses: expansion happens in the
/// guest, so the journal records the expanded calls.
pub fn call_proof_request<E: SteelGuestEnv>(
    env: &mut E,
    req: &CallProofRequest,
) -> Result<Vec<CallOutcome>, CallProofError> {
    let mut calls = req.calls.clone();
    extensions::expand_all(&req.templates, &mut calls).map_err(CallProofError::Segment)?;
    call_proof(env, &calls)
}

/// Execute one call: resolve its blob (decompressing if needed), build the virtual calldata
/// (`data || blob`), run the call, and build the segment table.
///
/// A call with a blob has its `reveal` spans applied to the **prefix**, and the blob is one
/// segment appended after them carrying the blob's **versioned hash** and its encoding `kind`.
/// The segments therefore always cover the whole virtual calldata.
fn call_one<E: SteelGuestEnv>(
    env: &mut E,
    call: &CallRequest,
) -> Result<CallOutcome, CallProofError> {
    let segments;
    let data;

    match &call.blob {
        None => {
            // validate the reveal spans *before* running anything, so a bad request fails fast
            segments = partition(&call.data, &call.reveal)?;
            data = call.data.clone();
        }
        Some(b) => {
            // a blob call's reveal spans apply to the prefix (they cannot reach into the blob:
            // the blob is one opaque segment committed by its versioned hash)
            let prefix_len = call.data.len() as u64;
            if call
                .reveal
                .iter()
                .any(|s| u64::from(s.offset) + u64::from(s.length) > prefix_len)
            {
                return Err(CallProofError::Segment(
                    "reveal span reaches into the blob; a blob is one segment".to_owned(),
                ));
            }
            let encoding = b.payload.kind();
            let blob = b
                .payload
                .clone()
                .decode()
                .map_err(CallProofError::Segment)?;
            let mut segs = partition(&call.data, &call.reveal)?;
            segs.push(extensions::blob_segment(prefix_len, &blob, encoding));
            segments = segs;
            data = extensions::virtual_calldata(&call.data, &blob);
        }
    }

    let res = env.call_raw(call.target, data.clone().into(), call.gas_limit)?;
    // sanity: the segment table must cover the whole calldata
    debug_assert_eq!(
        segments.iter().map(|s| s.length).sum::<u64>(),
        data.len() as u64
    );

    Ok(CallOutcome {
        target: call.target,
        call_data_hash: alloy_primitives::keccak256(&data),
        call_data_length: data.len() as u64,
        gas_limit: call.gas_limit,
        gas_used: res.gas_used,
        success: res.success,
        return_data: res.return_data.to_vec(),
        segments,
    })
}

/// The ABI-encoded journal tail: `abi_encode_params(CallResult[])`.
///
/// A Solidity consumer decodes it with `abi.decode(tail, (CallResult[]))`.
pub fn encode_tail(outcomes: &[CallOutcome]) -> Vec<u8> {
    let results: Vec<CallResult> = outcomes.iter().cloned().map(Into::into).collect();
    (results,).abi_encode_params()
}

/// The full journal: the 96-byte `Steel.sol` commitment followed by [`encode_tail`].
///
/// The first 96 bytes are `commitment.abi_encode()`, so the on-chain verifier slices them off
/// and calls `Steel.validateCommitment`. **That alone is not enough** — the journal bytes must
/// also be authenticated by the zkVM receipt (`seal` + `imageId`) before the tail is trusted.
pub fn journal(commitment: &steel_core::Commitment, outcomes: &[CallOutcome]) -> Vec<u8> {
    let mut out = commitment.abi_encode();
    out.extend_from_slice(&encode_tail(outcomes));
    out
}

/// Decodes a journal into its 96-byte commitment and its call results.
///
/// Runs [`validate_call`] on every decoded result, so a consumer that trusts this decode has
/// already checked the segment table's internal consistency.
pub fn decode_journal(journal: &[u8]) -> Result<(steel_core::Commitment, Vec<CallResult>), String> {
    if journal.len() < 96 {
        return Err(format!("journal too short: {} < 96", journal.len()));
    }
    let commitment = steel_core::Commitment::abi_decode(&journal[..96])
        .map_err(|e| format!("invalid commitment: {e}"))?;
    let (results,): (Vec<CallResult>,) =
        SolValue::abi_decode_params(&journal[96..]).map_err(|e| format!("invalid tail: {e}"))?;
    for c in &results {
        validate_call(c)?;
    }
    Ok((commitment, results))
}

/// The on-chain invariants of one call's segment table (the Rust mirror of what
/// `CallProof.decode` enforces):
///
/// * segments are contiguous starting at 0 and cover `[0, callDataLength)` exactly;
/// * a shown segment's `data` has the declared `length` and hashes to `hash`;
/// * a fully-shown call re-hashes to `callDataHash`.
pub fn validate_call(c: &CallResult) -> Result<(), String> {
    let mut cursor: u64 = 0;
    let mut all_shown = true;
    let mut concat: Vec<u8> = Vec::new();
    for (i, s) in c.segments.iter().enumerate() {
        if s.offset != cursor {
            return Err(format!(
                "segment {i}: offset {} does not follow the previous segment (expected {cursor})",
                s.offset
            ));
        }
        if s.length == 0 {
            return Err(format!("segment {i}: empty segment at offset {}", s.offset));
        }
        cursor = cursor
            .checked_add(s.length)
            .ok_or_else(|| format!("segment {i}: offset+length overflows"))?;
        let enc = crate::extensions::BlobEncoding::from_u8(s.kind)
            .ok_or_else(|| format!("segment {i}: unknown kind {}", s.kind))?;
        if s.data.is_empty() {
            all_shown = false;
        } else {
            if s.data.len() as u64 != s.length {
                return Err(format!(
                    "segment {i}: shown data is {} bytes, declared length is {}",
                    s.data.len(),
                    s.length
                ));
            }
            // a blob segment's hash is the EIP-4844 versioned hash (sha256), not keccak
            let h = match enc {
                crate::extensions::BlobEncoding::None => alloy_primitives::keccak256(&s.data),
                crate::extensions::BlobEncoding::Raw | crate::extensions::BlobEncoding::Gzip => {
                    crate::extensions::versioned_hash(&s.data)
                }
            };
            if h != s.hash {
                return Err(format!(
                    "segment {i}: shown data hashes to {h}, declared hash is {}",
                    s.hash
                ));
            }
            if all_shown {
                concat.extend_from_slice(&s.data);
            }
        }
    }
    if cursor != c.callDataLength {
        return Err(format!(
            "segments cover [0, {cursor}) but the calldata is {} bytes",
            c.callDataLength
        ));
    }
    if all_shown {
        let h = alloy_primitives::keccak256(&concat);
        if h != c.callDataHash {
            return Err(format!(
                "fully-shown calldata hashes to {h}, declared callDataHash is {}",
                c.callDataHash
            ));
        }
    }
    Ok(())
}

/// The `keccak256` of a call's shown segment `index`, if that segment is shown.
pub fn shown_segment(c: &CallResult, index: usize) -> Option<&[u8]> {
    let s = c.segments.get(index)?;
    if s.data.is_empty() {
        None
    } else {
        Some(s.data.as_ref())
    }
}

/// Finds the first call whose segment `index` hashes to `segment_hash`. Works whether the
/// segment is shown or kept in-proof (both commit `hash`).
pub fn find_segment_call(
    calls: &[CallResult],
    target: Address,
    index: usize,
    segment_hash: B256,
) -> Option<&CallResult> {
    calls.iter().find(|c| {
        c.target == target
            && c.segments
                .get(index)
                .is_some_and(|s| s.hash == segment_hash)
    })
}

/// A helper for a request built from typed `(target, data, gas_limit)` tuples that show nothing;
/// convenient for tests and host code.
pub fn request(
    chain_id: u64,
    block: OracleBlockId,
    calls: impl IntoIterator<Item = (Address, Vec<u8>, u64)>,
) -> CallProofRequest {
    CallProofRequest {
        chain_id,
        block,
        calls: calls
            .into_iter()
            .map(|(target, data, gas_limit)| CallRequest::hidden(target, data, gas_limit))
            .collect(),
        templates: Vec::new(),
    }
}

/// Turns a `u64` block number into an [`OracleBlockId`].
pub fn block_number(n: u64) -> OracleBlockId {
    OracleBlockId::Number(n)
}

/// The `U256` value of a call's gas limit, for host-side bookkeeping.
pub fn gas_limit_u256(gas_limit: u64) -> U256 {
    U256::from(gas_limit)
}
