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
//! # Journal
//!
//! `commitment.abi_encode() (96 bytes) || abi_encode_params(CallResult[])`, where
//!
//! ```solidity
//! struct CallResult {
//!     address target;      // call target
//!     bytes32 callDataHash; // keccak256(calldata) — binds the call without carrying it
//!     uint64 gasLimit;     // the gas limit the guest gave the call
//!     uint64 gasUsed;      // the gas the call actually used
//!     bool success;        // false for a revert or a halt (out-of-gas)
//!     bytes returnData;    // the return (or revert) data; empty for a halt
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

use alloy_primitives::{Address, B256, U256};
use alloy_sol_types::{SolValue, sol};
use steel_core::SteelGuestEnv;
use steel_core::ethereum::EthCallError;
use steel_core::ethereum::EthChainSpec;
use steel_core::oracle::OracleBlockId;

sol! {
    /// One call outcome, mirrored in `contracts/src/CallProof.sol`.
    ///
    /// Field order and types are the ABI contract with the Solidity decoder (`CallProofJournal`).
    /// Appending/inserting/reordering fields is a joint edit with the Solidity side.
    #[derive(Debug, PartialEq, Eq)]
    struct CallResult {
        address target;
        bytes32 callDataHash;
        uint64 gasLimit;
        uint64 gasUsed;
        bool success;
        bytes returnData;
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
    /// The gas limit given to the call.
    pub gas_limit: u64,
    /// The gas the call used.
    pub gas_used: u64,
    /// Whether the call succeeded (a revert or halt is `false`).
    pub success: bool,
    /// The return (or revert) data; empty for a halt.
    pub return_data: Vec<u8>,
}

impl From<CallOutcome> for CallResult {
    fn from(o: CallOutcome) -> Self {
        Self {
            target: o.target,
            callDataHash: o.call_data_hash,
            gasLimit: o.gas_limit,
            gasUsed: o.gas_used,
            success: o.success,
            returnData: o.return_data.into(),
        }
    }
}

/// Executes `calls` against `env`, returning the proven outcomes.
///
/// Run it twice per guest run — once against the recording oracle environment and once against
/// the validated environment — and assert the two results agree (the guest's job; see the
/// backend guest binaries).
pub fn call_proof<E: SteelGuestEnv>(
    env: &mut E,
    calls: &[CallRequest],
) -> Result<Vec<CallOutcome>, EthCallError> {
    let mut out = Vec::with_capacity(calls.len());
    for call in calls {
        let res = env.call_raw(call.target, call.data.clone().into(), call.gas_limit)?;
        out.push(CallOutcome {
            target: call.target,
            call_data_hash: alloy_primitives::keccak256(&call.data),
            gas_limit: call.gas_limit,
            gas_used: res.gas_used,
            success: res.success,
            return_data: res.return_data.to_vec(),
        });
    }
    Ok(out)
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
pub fn decode_journal(journal: &[u8]) -> Result<(steel_core::Commitment, Vec<CallResult>), String> {
    if journal.len() < 96 {
        return Err(format!("journal too short: {} < 96", journal.len()));
    }
    let commitment = steel_core::Commitment::abi_decode(&journal[..96])
        .map_err(|e| format!("invalid commitment: {e}"))?;
    let (results,): (Vec<CallResult>,) =
        SolValue::abi_decode_params(&journal[96..]).map_err(|e| format!("invalid tail: {e}"))?;
    Ok((commitment, results))
}

/// A helper for a request built from typed `(target, data, gas_limit)` tuples; convenient for
/// tests and host code.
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
            .map(|(target, data, gas_limit)| CallRequest {
                target,
                data,
                gas_limit,
            })
            .collect(),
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
