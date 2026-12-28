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

//! Nested commitments: a Steel commitment verified *inside* a Steel proof.
//!
//! The nested check is [`SteelVerifier::new(&outer_env).verify(&inner)`] — the same code path the
//! on-chain `Steel.sol` validator runs, against the outer env's own EIP-2935 history storage
//! contract (Prague) or `BLOCKHASH` (pre-EIP-2935). This test builds a real outer env with anvil
//! (Prague), mines some blocks, and checks:
//!
//! 1. an inner commitment to a recent block verifies inside the outer env;
//! 2. a commitment to a block with a wrong hash does not;
//! 3. a commitment for a different configID does not;
//! 4. the nested journal round-trips (`outer commitment ‖ NestedTail`).

#![cfg(feature = "host")]

use alloy::providers::{Provider, ProviderBuilder, ext::AnvilApi};
use alloy_primitives::B256;
use revm::primitives::hardfork::SpecId;
use steel_core::{
    Commitment, CommitmentVersion, SteelVerifier,
    config::ChainSpec,
    ethereum::EthEvmEnv,
    nested::{NestedTail, decode_nested_journal, nested_journal},
};
use test_log::test;

/// An anvil with the Prague hardfork (EIP-2935 history storage active) and `blocks` mined blocks.
async fn anvil_with_blocks(
    blocks: u64,
) -> (impl Provider + Clone + 'static, ChainSpec<SpecId>, u64) {
    let chain_spec = ChainSpec::new_single(31337, SpecId::PRAGUE);
    let provider = ProviderBuilder::new()
        .connect_anvil_with_wallet_and_config(|anvil| {
            anvil.chain_id(31337).args(["--hardfork", "prague"])
        })
        .unwrap();
    provider.anvil_mine(Some(blocks), None).await.unwrap();
    let latest = provider.get_block_number().await.unwrap();
    (provider, chain_spec, latest)
}

#[test(tokio::test)]
async fn nested_commitment_verifies_inside_the_outer_env() {
    let (provider, chain_spec, latest) = anvil_with_blocks(20).await;
    let config_id = chain_spec.digest();

    // The *outer* env: the latest block, preflight-free (we read history through the oracle).
    let mut env = EthEvmEnv::builder()
        .provider(provider.clone())
        .chain_spec(&chain_spec)
        .block_number(latest)
        .build()
        .await
        .unwrap();

    // The inner commitment: a recent block (EIP-2935 window).
    let inner_block = provider
        .get_block_by_number((latest - 5).into())
        .await
        .unwrap()
        .unwrap();
    let inner_commit = Commitment::new(
        CommitmentVersion::Block as u16,
        inner_block.header.number,
        inner_block.header.hash,
        config_id,
    );
    // The inner proof's journal: commitment head + a tail the head decoder ignores.
    let mut inner_journal = inner_commit.abi_encode();
    inner_journal.extend_from_slice(&[0u8; 32]);

    // Preflight the nested verification on the host (the EIP-2935 history contract read).
    SteelVerifier::preflight(&mut env)
        .verify(&inner_commit)
        .await
        .expect("host preflight of the nested commitment");

    // The guest: the nested check runs inside the outer env.
    let env = env.into_input().await.unwrap().into_env(&chain_spec);
    SteelVerifier::new(&env).verify(&inner_commit);

    // and the journal-head helper decodes the same commitment from the inner journal
    let decoded = Commitment::from_journal(&inner_journal).unwrap();
    assert_eq!(decoded, inner_commit);
}

#[test(tokio::test)]
async fn nested_commitment_rejects_a_wrong_digest() {
    let (provider, chain_spec, latest) = anvil_with_blocks(20).await;
    let config_id = chain_spec.digest();

    let mut env = EthEvmEnv::builder()
        .provider(provider.clone())
        .chain_spec(&chain_spec)
        .block_number(latest)
        .build()
        .await
        .unwrap();

    let inner_block = provider
        .get_block_by_number((latest - 3).into())
        .await
        .unwrap()
        .unwrap();
    // a forged digest for the same block number
    let forged = Commitment::new(
        CommitmentVersion::Block as u16,
        inner_block.header.number,
        B256::repeat_byte(0xDE),
        config_id,
    );

    // host preflight rejects it
    assert!(
        SteelVerifier::preflight(&mut env)
            .verify(&forged)
            .await
            .is_err()
    );

    // and so does the guest-side check (panics)
    let env = env.into_input().await.unwrap().into_env(&chain_spec);
    let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        SteelVerifier::new(&env).verify(&forged);
    }));
    assert!(
        checked.is_err(),
        "a forged nested commitment must not verify"
    );
}

#[test(tokio::test)]
async fn nested_commitment_rejects_a_foreign_config_id() {
    let (provider, chain_spec, latest) = anvil_with_blocks(20).await;
    let foreign_config = B256::repeat_byte(0x77);

    let mut env = EthEvmEnv::builder()
        .provider(provider.clone())
        .chain_spec(&chain_spec)
        .block_number(latest)
        .build()
        .await
        .unwrap();

    let inner_block = provider
        .get_block_by_number((latest - 3).into())
        .await
        .unwrap()
        .unwrap();
    // right block hash, wrong chain config
    let foreign = Commitment::new(
        CommitmentVersion::Block as u16,
        inner_block.header.number,
        inner_block.header.hash,
        foreign_config,
    );
    assert!(
        SteelVerifier::preflight(&mut env)
            .verify(&foreign)
            .await
            .is_err()
    );
}

#[test(tokio::test)]
async fn nested_journal_round_trips_with_the_verified_inner_commitment() {
    let (provider, chain_spec, latest) = anvil_with_blocks(20).await;
    let config_id = chain_spec.digest();

    let mut env = EthEvmEnv::builder()
        .provider(provider.clone())
        .chain_spec(&chain_spec)
        .block_number(latest)
        .build()
        .await
        .unwrap();

    let inner_block = provider
        .get_block_by_number((latest - 2).into())
        .await
        .unwrap()
        .unwrap();
    let inner = Commitment::new(
        CommitmentVersion::Block as u16,
        inner_block.header.number,
        inner_block.header.hash,
        config_id,
    );
    SteelVerifier::preflight(&mut env)
        .verify(&inner)
        .await
        .unwrap();

    let env = env.into_input().await.unwrap().into_env(&chain_spec);
    let outer = env.commitment().clone();

    // the verified inner commitment goes into the outer journal's tail
    let tail = NestedTail::new(
        B256::repeat_byte(0xAB), // inner program id
        B256::repeat_byte(0xCD), // inner journal digest
        &inner,
    );
    let journal = nested_journal(&outer, &tail);

    // the head is exactly the 96-byte outer commitment
    assert_eq!(
        &journal[..Commitment::ABI_ENCODED_SIZE],
        &outer.abi_encode()[..]
    );
    let (decoded_outer, decoded_tail) = decode_nested_journal(&journal).unwrap();
    assert_eq!(decoded_outer, outer);
    assert_eq!(decoded_tail, tail);
    assert_eq!(decoded_tail.inner, inner);
}
