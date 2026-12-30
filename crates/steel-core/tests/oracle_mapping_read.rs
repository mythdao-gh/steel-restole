//! Reference read for an oracle-backed registry: a mapping-of-mappings table plus a struct
//! anchor, proven through Steel's state oracle (no host preflight).
//!
//! This is the minimal shape of a "public read" guest: the guest asks the host for a block and
//! for the storage slots the view calls touch, the host answers with raw values and then with
//! EIP-1186 proofs for exactly that access set, and the guest re-executes the calls against the
//! validated state before committing the 96-byte Steel journal.
//!
//! Contract (`contracts/` form, compiled with solc 0.8.37, --optimize):
//! ```solidity
//! struct Anchor { bytes32 root; uint64 updatedAt; }
//! mapping(uint256 => mapping(bytes32 => bytes32)) public refs;   // nested mapping
//! mapping(uint256 => Anchor) public anchors;
//! function refsBatch(uint256 repoId, bytes32[] calldata names) external view returns (bytes32[] memory);
//! ```
//!
//! (The blob-git registry that motivated this shape now lives in its own repo; this test keeps
//! the generic nested-mapping + struct-anchor oracle read in steel-restole.)
#![cfg(feature = "host")]

use alloy::{
    network::Ethereum,
    providers::{Provider, ProviderBuilder, ext::AnvilApi},
    rpc::types::TransactionRequest,
};
use alloy_primitives::{Address, B256, Bytes, U256, address, hex};
use alloy_sol_types::SolCall;
use steel_core::{
    Contract, EvmBlockHeader, SteelGuestEnv,
    ethereum::STEEL_TEST_PRAGUE_CHAIN_SPEC,
    host::EthOracle,
    oracle::{CborCodec, EthOracleEnv, OracleBlockId, OracleCodec, OracleTransport},
};

/// Runtime bytecode of the probe registry above.
const PROBE_RUNTIME: &str = "608060405234801561000f575f5ffd5b506004361061004a575f3560e01c806305606b3a1461004e5780631001263f146100775780631d444833146100ec578063368b733e14610121575b5f5ffd5b61006161005c366004610222565b61016f565b60405161006e919061029c565b60405180910390f35b6100ea6100853660046102de565b5f83815260208181526040808320948352938152838220839055835180850185529283524267ffffffffffffffff908116848301908152958352600191829052939091209151825592519201805467ffffffffffffffff191692909116919091179055565b005b6101136100fa366004610307565b5f60208181529281526040808220909352908152205481565b60405190815260200161006e565b61015161012f366004610327565b600160208190525f9182526040909120805491015467ffffffffffffffff1682565b6040805192835267ffffffffffffffff90911660208301520161006e565b60608167ffffffffffffffff81111561018a5761018a61033e565b6040519080825280602002602001820160405280156101b3578160200160208202803683370190505b5090505f5b8281101561021a575f858152602081905260408120908585848181106101e0576101e0610352565b9050602002013581526020019081526020015f205482828151811061020757610207610352565b60209081029190910101526001016101b8565b509392505050565b5f5f5f60408486031215610234575f5ffd5b83359250602084013567ffffffffffffffff811115610251575f5ffd5b8401601f81018613610261575f5ffd5b803567ffffffffffffffff811115610277575f5ffd5b8660208260051b840101111561028b575f5ffd5b939660209190910195509293505050565b602080825282518282018190525f918401906040840190835b818110156102d35783518352602093840193909201916001016102b5565b509095945050505050565b5f5f5f606084860312156102f0575f5ffd5b505081359360208301359350604090920135919050565b5f5f60408385031215610318575f5ffd5b50508035926020909101359150565b5f60208284031215610337575f5ffd5b5035919050565b634e487b7160e01b5f52604160045260245ffd5b634e487b7160e01b5f52603260045260245ffdfea2646970667358221220515e1a7f6035d1868d90c465e61f5fe43b4f6dc13bc6635b0fc99b3addb14ff464736f6c63430008250033";

alloy::sol! {
    #[derive(Debug)]
    contract ProbeRegistry {
        struct Anchor { bytes32 root; uint64 updatedAt; }
        function setRef(uint256 repoId, bytes32 refName, bytes32 commitId) external;
        function refsBatch(uint256 repoId, bytes32[] names) external view returns (bytes32[] out);
        function anchors(uint256 repoId) external view returns (bytes32 root, uint64 updatedAt);
    }
}

/// In-process stand-in for a zkVM syscall channel: forwards the guest's encoded queries to the
/// very same host `EthOracle` the backends install.
struct LocalTransport<'a, P: Provider<Ethereum> + Clone> {
    oracle: &'a mut EthOracle<P>,
}

impl<P: Provider<Ethereum> + Clone> OracleTransport for LocalTransport<'_, P> {
    fn roundtrip(&mut self, request: &[u8]) -> Result<Vec<u8>, steel_core::oracle::OracleError> {
        let query: steel_core::oracle::OracleQuery = CborCodec::decode(request)?;
        let response = self
            .oracle
            .handle_query(query)
            .map_err(|err| steel_core::oracle::OracleError::Codec(err.to_string()))?;
        CborCodec::encode(&response)
    }
}

/// Returns the anvil instance too: dropping it shuts the child process down.
async fn deploy_and_seed(
    port: u16,
) -> (
    alloy::node_bindings::AnvilInstance,
    Address,
    U256,
    Vec<B256>,
    Vec<B256>,
) {
    let anvil = alloy::node_bindings::Anvil::new()
        .port(port)
        .chain_id(5733100018)
        .spawn();
    let provider =
        ProviderBuilder::new().connect_http(format!("http://localhost:{port}").parse().unwrap());
    let git: Address = address!("00000000000000000000000000000000000000cc");
    provider
        .anvil_set_code(git, Bytes::from(hex::decode(PROBE_RUNTIME).unwrap()))
        .await
        .unwrap();

    let repo_id = U256::from(7);
    let names: Vec<B256> = (0u8..8)
        .map(|i| {
            let mut b = [0u8; 32];
            b[0] = 0xaa;
            b[31] = i;
            B256::from(b)
        })
        .collect();
    let mut commits = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let mut commit = [0u8; 32];
        commit[31] = i as u8 + 1;
        let commit = B256::from(commit);
        commits.push(commit);
        let cd = ProbeRegistry::setRefCall {
            repoId: repo_id,
            refName: *name,
            commitId: commit,
        }
        .abi_encode();
        provider
            .send_transaction(
                TransactionRequest::default()
                    .from(address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266"))
                    .to(git)
                    .input(Bytes::from(cd).into()),
            )
            .await
            .unwrap()
            .watch()
            .await
            .unwrap();
    }
    (anvil, git, repo_id, names, commits)
}

/// Reads the nested-mapping ref table + the anchor through the oracle and checks that the
/// recording pass and the validated pass agree.
#[tokio::test(flavor = "multi_thread")]
async fn oracle_refs_and_anchor_read() {
    let (_anvil, git, repo_id, names, commits) = deploy_and_seed(18584u16).await;
    let provider = ProviderBuilder::new().connect_http("http://localhost:18584".parse().unwrap());
    let mut oracle = EthOracle::new(provider, STEEL_TEST_PRAGUE_CHAIN_SPEC.clone());
    let chain_spec = STEEL_TEST_PRAGUE_CHAIN_SPEC.clone();

    // phase 1: recording. The host serves raw state; the guest never sees a proof.
    let mut oracle_env = EthOracleEnv::<_, CborCodec>::init(
        chain_spec,
        OracleBlockId::Latest,
        LocalTransport {
            oracle: &mut oracle,
        },
    )
    .expect("oracle init");

    let recorded_refs = oracle_env
        .call(
            git,
            &ProbeRegistry::refsBatchCall {
                repoId: repo_id,
                names: names.clone(),
            },
        )
        .expect("recorded refsBatch");
    let recorded_anchor = oracle_env
        .call(git, &ProbeRegistry::anchorsCall { repoId: repo_id })
        .expect("recorded anchors");

    // phase 2: validation. The host now hands over the ProofDb for exactly the served accesses.
    let env = oracle_env.finalize().expect("finalize");
    let validated_refs = Contract::new(git, &env)
        .call_builder(&ProbeRegistry::refsBatchCall {
            repoId: repo_id,
            names: names.clone(),
        })
        .call();
    let validated_anchor = Contract::new(git, &env)
        .call_builder(&ProbeRegistry::anchorsCall { repoId: repo_id })
        .call();

    assert_eq!(recorded_refs, commits, "nested-mapping slots decoded");
    assert_eq!(
        validated_refs, recorded_refs,
        "refs parity recording/validated"
    );
    assert_eq!(
        validated_anchor.root, recorded_anchor.root,
        "anchor root parity"
    );
    assert_eq!(
        validated_anchor.updatedAt, recorded_anchor.updatedAt,
        "anchor timestamp parity"
    );
    assert_eq!(validated_anchor.root, commits[7], "anchor = last commit");

    // the guest's public output is the 96-byte Steel journal — it commits to the block, not to
    // the refs; the refs are bound because every slot the calls read is proven against that block.
    let journal = env.commitment().abi_encode();
    assert_eq!(journal.len(), 96);
    // the journal is (id, digest, configID): id packs version 0 (block) and the block number,
    // digest is the block hash, configID the chain spec digest
    let (claim_id, version) = env.commitment().decode_id();
    assert_eq!(version, 0, "oracle protocol v1 only commits block (V0)");
    assert_eq!(claim_id, U256::from(env.header().number()));
    assert_eq!(journal[..32], claim_id.to_be_bytes::<32>());
    println!("journal = {}", hex::encode(&journal));
}
