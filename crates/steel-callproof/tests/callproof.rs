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

//! Host-side checks for the call-proof utility crate:
//! - the journal encoding is `commitment.abi_encode() || abi_encode_params(CallResult[])`;
//! - `call_raw` honours an arbitrary gas limit on an Osaka EVM (above the EIP-7825 cap), which is
//!   the property the "arbitrary gas limit" requirement rests on.

use alloy::providers::{Provider, ProviderBuilder, WalletProvider};
use alloy_primitives::{Bytes, U256, address, b256, hex};
use alloy_sol_types::{SolCall, sol};
use steel_callproof::{CallOutcome, CallRequest, call_proof, decode_journal, journal};
use steel_core::SteelGuestEnv;
use steel_core::ethereum::{EthEvmEnv, STEEL_TEST_OSAKA_CHAIN_SPEC};

sol! {
    contract Value {
        function val() external view returns (uint256);
    }
}

const PORT: u16 = 18548;
const HUGE: u64 = 100_000_000;

#[test]
fn journal_encoding_is_commitment_plus_abi_call_results() {
    let commitment = steel_core::Commitment::new(
        0,
        7,
        b256!("1111111111111111111111111111111111111111111111111111111111111111"),
        b256!("2222222222222222222222222222222222222222222222222222222222222222"),
    );
    let outcomes = vec![CallOutcome {
        target: address!("00000000000000000000000000000000000000aa"),
        call_data_hash: b256!("3333333333333333333333333333333333333333333333333333333333333333"),
        call_data_length: 36,
        gas_limit: HUGE,
        gas_used: 21_000,
        success: true,
        return_data: vec![0u8; 32],
        segments: vec![steel_callproof::Segment {
            offset: 0,
            length: 36,
            hash: b256!("3333333333333333333333333333333333333333333333333333333333333333"),
            data: alloy_primitives::Bytes::new(),
            kind: 0,
        }],
    }];
    let j = journal(&commitment, &outcomes);
    // the first 96 bytes are the commitment itself
    assert_eq!(&j[..96], commitment.abi_encode().as_slice());
    // round-trips through the shared decoder
    let (c, results) = decode_journal(&j).expect("decode");
    assert_eq!(c, commitment);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].target, outcomes[0].target);
    assert_eq!(results[0].gasLimit, HUGE);
    assert_eq!(results[0].gasUsed, 21_000);
    assert!(results[0].success);
    assert_eq!(results[0].returnData.as_ref(), &[0u8; 32]);
}

#[tokio::test(flavor = "multi_thread")]
async fn call_raw_honours_arbitrary_gas_limit() {
    let chain_spec = &STEEL_TEST_OSAKA_CHAIN_SPEC;
    let fork = chain_spec.active_fork(0, 0).unwrap();
    let provider = ProviderBuilder::new()
        .connect_anvil_with_wallet_and_config(|anvil| {
            anvil
                .chain_id(chain_spec.chain_id())
                .port(PORT)
                .args(["--hardfork", fork.to_string().as_str()])
        })
        .unwrap();
    let _ = provider.default_signer_address();

    let value = address!("00000000000000000000000000000000000000aa");
    {
        use alloy::providers::ext::AnvilApi;
        provider
            .anvil_set_code(
                value,
                Bytes::from(hex::decode("60005460005260206000f3").unwrap()),
            )
            .await
            .unwrap();
        provider
            .anvil_set_storage_at(
                value,
                U256::ZERO,
                alloy_primitives::B256::from(U256::from(42u64)),
            )
            .await
            .unwrap();
        provider.anvil_mine(Some(1), None).await.unwrap();
    }
    let block = provider.get_block_number().await.unwrap();

    // build a validated guest env for the block
    let mut host_env = EthEvmEnv::builder()
        .provider(provider.clone())
        .chain_spec(chain_spec)
        .block_number(block)
        .build()
        .await
        .unwrap();
    {
        let mut c = steel_core::Contract::preflight(value, &mut host_env);
        let data = Value::valCall {}.abi_encode();
        let mut b = c.raw(Bytes::from(data.clone()));
        b.tx.gas_limit = HUGE;
        let _ = b.call().await.unwrap();
    }
    let input = host_env.into_input().await.unwrap();
    let mut env = input.into_env(chain_spec);

    // the gas cap is lifted: a 100M-gas call runs (Osaka's EIP-7825 cap is 16,777,216)
    let data = Value::valCall {}.abi_encode();
    let outcome = env
        .call_raw(value, Bytes::from(data.clone()), HUGE)
        .expect("call_raw");
    assert!(outcome.success);
    assert_eq!(U256::from_be_slice(&outcome.return_data), U256::from(42u64));
    assert!(HUGE > 16_777_216);
    assert_eq!(outcome.gas_used, outcome.gas_used.min(HUGE));
    assert!(outcome.gas_used > 0);

    // and the call-proof app over a `SteelGuestEnv` matches a direct call
    let calls = vec![CallRequest::hidden(value, data.clone(), HUGE)];
    let outcomes = call_proof(&mut env, &calls).expect("call_proof");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].gas_limit, HUGE);
    assert_eq!(
        outcomes[0].call_data_hash,
        alloy_primitives::keccak256(&data)
    );
    assert!(outcomes[0].success);
    assert_eq!(
        U256::from_be_slice(&outcomes[0].return_data),
        U256::from(42u64)
    );
}
