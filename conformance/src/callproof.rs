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

//! The shared call-proof vector: every backend's call-proof test uses this one target.
//!
//! It deploys three tiny contracts on an Osaka anvil and builds a `CallProofRequest` exercising
//! a successful `val()` call, a reverting call, and an EOA call — each with a gas limit, and the
//! first **far above the EIP-7825 per-transaction cap** (16,777,216), which is the whole point
//! of the utility.

use alloy::providers::{Provider, ext::AnvilApi};
use alloy_primitives::{Address, B256, Bytes, U256, address, hex, keccak256};
use alloy_sol_types::{SolCall, sol};
use steel_callproof::{CallProofRequest, CallRequest, SegmentSpan};
use steel_core::ethereum::STEEL_TEST_OSAKA_CHAIN_SPEC;
use steel_core::oracle::OracleBlockId;

sol! {
    contract Value {
        function val() external view returns (uint256);
        /// Returns the calldataload(4) word — used for the segmented-calldata case.
        function echo(bytes32 x) external pure returns (bytes32);
    }
}

/// `val()` runtime: `sload(0)`, return it (`PUSH1 0 SLOAD PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN`).
const VALUE_RUNTIME: &str = "60005460005260206000f3";
/// `echo(bytes32)` runtime: `calldataload(4)`, return it.
const ECHO_RUNTIME: &str = "60043560005260206000f3";
/// Reverts unconditionally: `PUSH1 0 PUSH1 0 REVERT`.
const REVERT_RUNTIME: &str = "60006000fd";

/// The pinned call-proof vector: the three calls, the target addresses, and the pinned block.
#[derive(Debug, Clone)]
pub struct CallProofVector {
    /// The `val()` contract (returns 42).
    pub value: Address,
    /// The reverting contract.
    pub reverts: Address,
    /// The EOA-like target (no code).
    pub eoa: Address,
    /// The `echo(bytes32)` contract: returns its argument.
    pub echo: Address,
    /// The pinned block number.
    pub block: u64,
    /// The pinned block hash.
    pub block_hash: B256,
    /// The calls the guest must execute.
    pub calls: Vec<CallRequest>,
}

/// The gas limit given to the `val()` call: far above the EIP-7825 tx cap.
pub const HUGE_GAS: u64 = 100_000_000;

/// The argument word passed to the segmented `echo(bytes32)` call.
pub const ECHO_ARG: B256 =
    alloy_primitives::b256!("abababababababababababababababababababababababababababababababab");

/// Deploys the vector's contracts on an anvil (Osaka EVM) and returns the pinned read target.
///
/// The caller keeps the provider (dropping it stops anvil).
pub async fn seed_callproof<P: Provider<alloy::network::Ethereum>>(
    provider: P,
) -> anyhow::Result<CallProofVector> {
    let value = address!("00000000000000000000000000000000000000aa");
    let reverts = address!("00000000000000000000000000000000000000bb");
    let eoa = address!("00000000000000000000000000000000000000ee");
    let echo = address!("00000000000000000000000000000000000000cc");

    provider
        .anvil_set_code(value, Bytes::from(hex::decode(VALUE_RUNTIME)?))
        .await?;
    // slot 0 = 42, so val() returns 42
    provider
        .anvil_set_storage_at(value, U256::ZERO, B256::from(U256::from(42u64)))
        .await?;
    provider
        .anvil_set_code(reverts, Bytes::from(hex::decode(REVERT_RUNTIME)?))
        .await?;
    provider
        .anvil_set_code(echo, Bytes::from(hex::decode(ECHO_RUNTIME)?))
        .await?;
    provider.anvil_mine(Some(1), None).await?;

    let block = provider.get_block_number().await?;
    let block_hash = provider
        .get_block_by_number(block.into())
        .await?
        .ok_or_else(|| anyhow::anyhow!("block {block} not found"))?
        .header
        .hash;

    let calls = vec![
        // a fully-hidden call: the whole calldata is one in-proof segment
        CallRequest::hidden(value, Value::valCall {}.abi_encode(), HUGE_GAS),
        // a reverting call, hidden
        CallRequest::hidden(reverts, Value::valCall {}.abi_encode(), 5_000_000),
        // an EOA call, hidden
        CallRequest::hidden(eoa, vec![0x12, 0x34, 0x56, 0x78], 5_000_000),
        // a segmented call: the 4-byte selector is SHOWN, the 32-byte argument word HIDDEN
        CallRequest::revealed(
            echo,
            Value::echoCall { x: ECHO_ARG }.abi_encode(),
            5_000_000,
            vec![SegmentSpan::new(0, 4)],
        ),
    ];

    Ok(CallProofVector {
        value,
        reverts,
        eoa,
        echo,
        block,
        block_hash,
        calls,
    })
}

impl CallProofVector {
    /// The chain spec the vector is pinned to.
    pub fn chain_spec(&self) -> &'static steel_core::ethereum::EthChainSpec {
        &STEEL_TEST_OSAKA_CHAIN_SPEC
    }

    /// The `CallProofRequest` to send to the guest.
    pub fn request(&self) -> CallProofRequest {
        CallProofRequest {
            chain_id: self.chain_spec().chain_id(),
            block: OracleBlockId::Number(self.block),
            calls: self.calls.clone(),
            templates: Vec::new(),
        }
    }

    /// The expected `keccak256(callData)` for the `val()` call.
    pub fn val_call_data_hash(&self) -> B256 {
        keccak256(Value::valCall {}.abi_encode())
    }

    /// Asserts a decoded call-proof journal matches the vector: commitment binds the pinned block,
    /// and the three calls have the expected outcomes (with the huge gas limit honoured).
    pub fn assert_journal(&self, journal: &[u8]) -> anyhow::Result<()> {
        let (commitment, results) = steel_callproof::decode_journal(journal)
            .map_err(|e| anyhow::anyhow!("journal decode: {e}"))?;
        anyhow::ensure!(
            commitment.digest == self.block_hash,
            "commitment block hash"
        );
        anyhow::ensure!(
            commitment.id == U256::from(self.block),
            "commitment block number"
        );
        anyhow::ensure!(
            commitment.configID == self.chain_spec().digest(),
            "commitment configID"
        );
        anyhow::ensure!(results.len() == 4, "expected 4 call results");

        // call 1: val() == 42, huge gas limit preserved
        anyhow::ensure!(results[0].target == self.value, "call 1 target");
        anyhow::ensure!(
            results[0].callDataHash == self.val_call_data_hash(),
            "call 1 callDataHash"
        );
        anyhow::ensure!(results[0].gasLimit == HUGE_GAS, "call 1 gasLimit");
        anyhow::ensure!(results[0].success, "call 1 success");
        anyhow::ensure!(
            U256::from_be_slice(&results[0].returnData) == U256::from(42u64),
            "call 1 returned 42"
        );
        anyhow::ensure!(
            results[0].gasLimit > 16_777_216,
            "call 1 gas limit exceeds the EIP-7825 tx cap"
        );

        // call 2: revert reported as failure
        anyhow::ensure!(results[1].target == self.reverts, "call 2 target");
        anyhow::ensure!(
            !results[1].success,
            "call 2 must report a revert as failure"
        );

        // call 3: EOA call succeeds with empty return data
        anyhow::ensure!(results[2].target == self.eoa, "call 3 target");
        anyhow::ensure!(results[2].success, "call 3 success");
        anyhow::ensure!(results[2].returnData.is_empty(), "call 3 empty return");

        // call 4: segmented — segment 0 (the selector) is SHOWN, segment 1 HIDDEN
        anyhow::ensure!(results[3].target == self.echo, "call 4 target");
        anyhow::ensure!(results[3].success, "call 4 success");
        anyhow::ensure!(
            results[3].returnData.as_ref() == ECHO_ARG.as_slice(),
            "call 4 echo returned its hidden argument"
        );
        anyhow::ensure!(
            results[3].segments.len() == 2,
            "call 4 has 2 segments, got {} (len {}, hash {})",
            results[3].segments.len(),
            results[3].callDataLength,
            results[3].callDataHash
        );
        let echo_data = Value::echoCall { x: ECHO_ARG }.abi_encode();
        let shown = &results[3].segments[0];
        anyhow::ensure!(shown.offset == 0 && shown.length == 4, "call 4 shown span");
        anyhow::ensure!(
            shown.data.as_ref() == &echo_data[..4],
            "call 4 segment 0 is the selector"
        );
        let hidden = &results[3].segments[1];
        anyhow::ensure!(
            hidden.offset == 4 && hidden.length == 32,
            "call 4 hidden span"
        );
        anyhow::ensure!(hidden.data.is_empty(), "call 4 hidden segment has no data");
        anyhow::ensure!(
            hidden.hash == keccak256(&echo_data[4..]),
            "call 4 hidden segment hash"
        );
        // the whole calldata is still bound by callDataHash
        anyhow::ensure!(
            results[3].callDataHash == keccak256(&echo_data),
            "call 4 callDataHash"
        );
        anyhow::ensure!(results[3].callDataLength == 36, "call 4 length");
        Ok(())
    }
}

/// The expected journal for a vector, computed host-side: preflight the same calls against an
/// RPC-backed Steel host env, turn the input into a validated env, and run the call-proof app
/// on it. Used by the Airbender backend (which commits a hash of the journal) to derive the
/// expected 8-word output.
pub async fn expected_journal<P>(provider: P, v: &CallProofVector) -> anyhow::Result<Vec<u8>>
where
    P: Provider<alloy::network::Ethereum> + Clone + Send + Sync + 'static,
{
    let mut env = steel_core::ethereum::EthEvmEnv::builder()
        .provider(provider)
        .chain_spec(v.chain_spec())
        .block_number(v.block)
        .build()
        .await?;

    // preflight each call on the host env so the resulting input carries its state proofs
    for call in &v.calls {
        let mut c = steel_core::Contract::preflight(call.target, &mut env);
        let mut b = c.raw(Bytes::from(call.data.clone()));
        b.tx.gas_limit = call.gas_limit;
        // ignore revert/OOG outcomes: this is just to capture the access set
        let _ = b.call().await;
    }

    let input = env.into_input().await?;
    let mut guest_env = input.into_env(v.chain_spec());
    let outcomes = steel_callproof::call_proof(&mut guest_env, &v.calls)?;
    Ok(steel_callproof::journal(guest_env.commitment(), &outcomes))
}
