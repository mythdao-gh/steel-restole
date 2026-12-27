# Plan: batched templates, blob posts, and compressed blob calldata

Three extensions to the call-proof utility and BatchHard.

## 1. Batch calls in the proof contract (one template, many calls)

Today `CallProofRequest`/`call_proof` takes a `Vec<CallRequest>` and the guest runs each call
independently. That already batches *calls*; what is missing is a **template**: the caller passes
one call shape and a list of bindings, and the proof contract expands and executes them all.

Add to `crates/steel-callproof`:

```rust
/// One template call + the per-instance bindings that fill it.
pub struct CallTemplate {
    pub target: Address,
    pub prefix: Vec<u8>,        // fixed calldata bytes before the first binding
    pub bindings: Vec<TemplateSlot>, // where each instance's values are spliced
    pub gas_limit: u64,
    pub reveal: Vec<SegmentSpan>,   // applied per expanded call
    pub instances: Vec<TemplateInstance>, // the per-call parameter values
}
pub struct TemplateSlot { pub offset: u32, pub length: u32 } // a span to substitute
pub struct TemplateInstance { pub values: Vec<Vec<u8>> } // one per slot
```

`expand_template(template)` produces `Vec<CallRequest>` (the concrete calldata for every
instance), so the rest of the pipeline (`call_proof`, `partition`, journal) is unchanged. The
`CallProofRequest` gains an optional `templates: Vec<CallTemplate>` that the guest expands (or
the caller pre-expands — the guest never trusts a pre-expanded list blindly: it expands itself
from the template, and the journal records the expanded calls).

Solidity: `CallProofVerifier` gains a **batch requirement** — `requireCallsReturn(indices,
journal, seal, targets, dataHashes, returnDataHashes)` that verifies the journal once and loops
over many expected outcomes (the template's expansion), instead of one receipt check per call.

## 2. Blob support (BatchHard posts; blobs as segments in virtual calldata in ZK)

A blohard post is a `contentHash` (keccak of off-chain content) plus its author. A **blob post**
carries the content itself in an EIP-4844 blob, so the post is verifiable without a host.

### Rust (call-proof, in-proof)

- `CallRequest` gains an optional `blob` binding: `BlobSource { index: u64, data: Vec<u8> }` — the
  blob's bytes are referenced as **virtual calldata**: the guest sees `data = prefix || blob_bytes`
  for the call (a BLOBHASH-style splice the guest itself performs; the EVM's `BLOBHASH` opcode
  returns zeros in the guest, so the binding is by the guest, not the opcode).
- `Segment`/`CallResult` already carry a segment `hash` and a `shown`/`hidden` flag; a blob segment
  is a segment whose `hash` is the **versioned hash** `0x01 || sha256(blob)[1:]` when the call
  binds an EIP-4844 blob, and `keccak256(blob)` otherwise. Add a `kind` field to `Segment`:
  `0 = calldata bytes`, `1 = eip4844 blob` (hash = versioned hash).
- The guest binds the blob by computing the versioned hash from the bytes it was given and
  checking it against the `blob_versioned_hashes` of the committed block (which the **host** must
  supply with the block, since revm's `BLOBHASH` is zero in the guest — `steel-core` gains
  `block_versioned_hashes` in the oracle's `Init` response, and the guest validates the count and
  hashes). The journal then proves "blob with versioned hash V was used as calldata segment k of
  call i", which the on-chain verifier checks by comparing V to the block's public blob data.

### BatchHard

`Post` gains `blobVersionedHash: bytes32` (zero for a normal post). `postBatch` accepts a
`BlobBatch` companion: for each blob post the submitter includes the blob (a real EIP-4844
sidecar; or, for a non-ZK batch, the bytes inline), the contract records the versioned hash, and
the batch verifies `keccak256(content)` vs the blob's payload. `postBatchBlob` is the
blob-carrying entry point (the `postBySig` loop is the same; only the author must have signed the
blob's versioned hash as the content hash).

## 3. Compressed (gzip) blobs in ZK

EIP-4844 blobs are fixed 131072-byte fields; blob content is usually small, so a blob is mostly
zero padding. For ZK, the guest receives a **gzip-compressed** blob payload and:
- decompresses it **in the guest** (must be `no_std`; `miniz_oxide` 0.9 has `no_std` + `alloc`);
- verifies the decompressed bytes hash to the content hash the post is signed over;
- binds the blob's versioned hash as in (2).

Add to `crates/steel-callproof` a `BlobPayload` enum: `Raw(Vec<u8>)` or `Gzip(Vec<u8>)`, with
`decode()` producing the blob bytes. The guest tries each: gzip magic `1f 8b` → inflate; else raw.
The journal's `Segment` records the compression (`kind`: `2 = gzip blob`) so the verifier knows
what the versioned hash commits to.

Compression helper for the host/test harness: `flate2`/`miniz_oxide` in the workspace (host side);
guest side uses `miniz_oxide` directly (no_std).

### Deliverables

| path | what |
| --- | --- |
| `crates/steel-callproof/src/lib.rs` | `CallTemplate`/`expand_template`; `BlobSource`/`BlobPayload`/`decode_blob`; `Segment.kind`; blob binding in `call_proof` |
| `crates/steel-callproof/tests/*.rs` | template expansion, blob binding, gzip round-trip tests |
| `contracts/src/CallProof.sol` | `Segment.kind`, batch `requireCallsReturn`, blob segment checks |
| `contracts/src/batchhard/*` | `Post.blobVersionedHash`, `postBatchBlob`, blob verification |
| `contracts/test/*.t.sol` | template batch, blob post, gzip blob |
| `binding` / guest bins | unchanged flow (expansion happens inside `call_proof`) |
