//! The EIP-4844 KZG point-evaluation precompile (0x0a) must behave identically in the *guest*
//! EVM and on the host: a Steel guest can therefore verify that a blob commitment (KZG proof)
//! matches a versioned hash, as long as the versioned hash itself is bound by the commitment.
//!
//! Note: the precompile's availability requires the `c-kzg`/`blst` revm features on the host;
//! in guests revm falls back to its arkworks BLS12-381 implementation.
#![cfg(feature = "host")]
use alloy::providers::{ProviderBuilder, ext::AnvilApi};
use alloy_primitives::{Address, Bytes, address, hex};
use steel_core::ethereum::{EthEvmEnv, STEEL_TEST_PRAGUE_CHAIN_SPEC};
use steel_core::{Contract, EvmBlockHeader};

const COMMITMENT: &str = "8f59a8d2a1a625a17f3fea0fe5eb8c896db3764f3185481bc22f91b4aaffcca25f26936857bc3a7c2539ea8ec3a952b7";
const Z: &str = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000";
const Y: &str = "1522a4a7f34e1ea350ae07c29c96c7e79655aa926122e95fe69fcbd932ca49e9";
const PROOF: &str = "a62ad71d14c5719385c0686f1871430475bf3a00f0aa3f7b8dd99a9abc2160744faf0070725e00b60ad9a026a15b1a8c";

fn input_data() -> Bytes {
    use sha2::{Digest, Sha256};
    let commitment = hex::decode(COMMITMENT).unwrap();
    let mut vh: [u8; 32] = Sha256::digest(&commitment).into();
    vh[0] = 0x01;
    let mut d = Vec::new();
    d.extend_from_slice(&vh);
    d.extend_from_slice(&hex::decode(Z).unwrap());
    d.extend_from_slice(&hex::decode(Y).unwrap());
    d.extend_from_slice(&commitment);
    d.extend_from_slice(&hex::decode(PROOF).unwrap());
    Bytes::from(d)
}

#[tokio::test(flavor = "multi_thread")]
async fn kzg_precompile_in_guest_env() {
    let p = ProviderBuilder::new()
        .connect_anvil_with_wallet_and_config(|a| a.chain_id(5733100018).port(18580u16))
        .unwrap();
    let precompile: Address = address!("000000000000000000000000000000000000000a");
    let slot_contract: Address = address!("00000000000000000000000000000000000000aa");
    p.anvil_set_code(
        slot_contract,
        Bytes::from(
            hex::decode("602a600055600b6011600039600b6000f360005460005260206000f3").unwrap(),
        ),
    )
    .await
    .unwrap();
    p.anvil_mine(Some(1), None).await.unwrap();

    // build the env AFTER the mine so header/state root match
    let mut env = EthEvmEnv::builder()
        .provider(ProviderBuilder::new().connect_http("http://localhost:18580".parse().unwrap()))
        .chain_spec(&STEEL_TEST_PRAGUE_CHAIN_SPEC)
        .build()
        .await
        .unwrap();
    let n = env.header().number();
    println!("env block number = {n}");

    // one real state read so into_input carries a proof
    let _ = Contract::preflight(slot_contract, &mut env)
        .raw(Bytes::from(vec![0u8; 4]))
        .call()
        .await
        .unwrap();
    let host_out = Contract::preflight(precompile, &mut env)
        .raw(input_data())
        .call()
        .await
        .unwrap();
    let input = env.into_input().await.unwrap();
    let guest_env = input.into_env(&STEEL_TEST_PRAGUE_CHAIN_SPEC);
    let guest_out = Contract::new(precompile, &guest_env)
        .raw(input_data())
        .call();
    println!("host   ={}", hex::encode(&host_out));
    println!("guest  ={}", hex::encode(&guest_out));
    assert_eq!(host_out, guest_out, "KZG precompile differs host vs guest");
    assert_eq!(
        guest_out.len(),
        64,
        "expected FIELD_ELEMENTS_PER_BLOB ++ BLS_MODULUS"
    );
}
