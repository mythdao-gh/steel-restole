// Debug: do oracle finalize and preflight produce inputs that validate identically?
use alloy::network::TransactionBuilder;
use alloy::providers::{Provider, ProviderBuilder};
use alloy_primitives::U256;
use steel_core::Contract;
use steel_core::ethereum::{EthEvmEnv, STEEL_TEST_PRAGUE_CHAIN_SPEC};
use steel_core::host::EthOracle;
use steel_core::oracle::{OracleBlockId, OracleQuery, OracleResponse};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_vs_preflight() {
    let chain_id = STEEL_TEST_PRAGUE_CHAIN_SPEC.chain_id();
    let fork = STEEL_TEST_PRAGUE_CHAIN_SPEC.active_fork(0, 0).unwrap();
    let provider = ProviderBuilder::new()
        .connect_anvil_with_wallet_and_config(|anvil| {
            anvil
                .chain_id(chain_id)
                .port(18548u16)
                .args(["--hardfork", fork.to_string().as_str()])
        })
        .unwrap();
    let mut req = alloy::rpc::types::TransactionRequest::default();
    req.set_deploy_code(steel_guest_test::DEMO_CONTRACT_INIT);
    let receipt = provider
        .send_transaction(req)
        .await
        .unwrap()
        .get_receipt()
        .await
        .unwrap();
    let contract = receipt.contract_address.unwrap();
    let block_number = provider.get_block_number().await.unwrap();

    // preflight reference
    let mut env = EthEvmEnv::builder()
        .provider(provider.clone())
        .chain_spec(&STEEL_TEST_PRAGUE_CHAIN_SPEC)
        .block_number_or_tag(steel_core::host::BlockNumberOrTag::Number(block_number))
        .build()
        .await
        .unwrap();
    {
        use steel_guest_test::Value;
        let v = Contract::preflight(contract, &mut env)
            .call_builder(&Value::valCall {})
            .call()
            .await
            .unwrap();
        assert_eq!(v, U256::from(42u64));
    }
    eprintln!("MARK: preflight done");
    let preflight_input = env.into_input().await.unwrap();
    eprintln!("MARK: preflight into_env input ready");
    let preflight_env = preflight_input.into_env(&STEEL_TEST_PRAGUE_CHAIN_SPEC);
    let preflight_commit = preflight_env.commitment().clone();

    // oracle
    let mut oracle = EthOracle::new(provider.clone(), STEEL_TEST_PRAGUE_CHAIN_SPEC.clone());
    let OracleResponse::Init { commit, .. } = oracle
        .handle_query(OracleQuery::Init {
            block: OracleBlockId::Number(block_number),
        })
        .unwrap()
    else {
        panic!()
    };
    oracle.handle_query(OracleQuery::Basic(contract)).unwrap();
    oracle
        .handle_query(OracleQuery::Storage {
            address: contract,
            index: U256::ZERO,
        })
        .unwrap();
    let OracleResponse::Finalize(oracle_input) =
        oracle.handle_query(OracleQuery::Finalize).unwrap()
    else {
        panic!()
    };
    eprintln!("MARK: finalize done");
    let oracle_env = oracle_input.into_env(&STEEL_TEST_PRAGUE_CHAIN_SPEC);
    eprintln!("MARK: oracle into_env done");

    // both must validate and produce the same commitment and call result
    assert_eq!(oracle_env.commitment(), &preflight_commit);
    assert_eq!(oracle_env.commitment(), &commit);
    {
        use steel_guest_test::Value;
        let v = Contract::new(contract, &oracle_env)
            .call_builder(&Value::valCall {})
            .call();
        assert_eq!(v, U256::from(42u64));
    }
}
