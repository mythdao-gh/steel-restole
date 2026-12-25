// Debug: does the finalize input survive the postcard roundtrip and validate?
use alloy::providers::{Provider, ProviderBuilder};
use steel_core::ethereum::STEEL_TEST_PRAGUE_CHAIN_SPEC;
use steel_core::host::EthOracle;
use steel_core::oracle::{OracleBlockId, OracleCodec, OracleQuery, OracleResponse, PostcardCodec};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_finalize_debug() {
    let chain_id = STEEL_TEST_PRAGUE_CHAIN_SPEC.chain_id();
    let fork = STEEL_TEST_PRAGUE_CHAIN_SPEC.active_fork(0, 0).unwrap();
    let provider = ProviderBuilder::new()
        .connect_anvil_with_wallet_and_config(|anvil| {
            anvil
                .chain_id(chain_id)
                .port(18547u16)
                .args(["--hardfork", fork.to_string().as_str()])
        })
        .unwrap();
    let mut req = alloy::rpc::types::TransactionRequest::default();
    alloy::network::TransactionBuilder::set_deploy_code(
        &mut req,
        steel_guest_test::DEMO_CONTRACT_INIT,
    );
    let receipt = provider
        .send_transaction(req)
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    let contract = receipt.contract_address.unwrap();
    assert!(receipt.status(), "deploy failed");
    let block_number = provider.get_block_number().await.unwrap();
    let block = provider
        .get_block_by_number(block_number.into())
        .await
        .unwrap()
        .unwrap();

    let mut oracle = EthOracle::new(provider.clone(), STEEL_TEST_PRAGUE_CHAIN_SPEC.clone());
    let OracleResponse::Init { header: _, commit } = oracle
        .handle_query(OracleQuery::Init {
            block: OracleBlockId::Number(block_number),
        })
        .unwrap()
    else {
        panic!("bad init")
    };
    assert_eq!(commit.digest, block.header.hash, "init digest");

    let OracleResponse::Basic(_) = oracle.handle_query(OracleQuery::Basic(contract)).unwrap()
    else {
        panic!()
    };
    let OracleResponse::Storage(_) = oracle
        .handle_query(OracleQuery::Storage {
            address: contract,
            index: Default::default(),
        })
        .unwrap()
    else {
        panic!()
    };
    let OracleResponse::Finalize(input) = oracle.handle_query(OracleQuery::Finalize).unwrap()
    else {
        panic!()
    };

    // postcard roundtrip
    let bytes = PostcardCodec::encode(&OracleResponse::Finalize(input)).unwrap();
    let OracleResponse::Finalize(decoded) =
        PostcardCodec::decode::<OracleResponse>(&bytes).unwrap()
    else {
        panic!("decode failed")
    };
    let env = decoded.into_env(&STEEL_TEST_PRAGUE_CHAIN_SPEC);
    assert_eq!(
        env.commitment().digest,
        block.header.hash,
        "finalized digest"
    );
}
