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

//! The pinned `BlobGit` contract (prawna `contracts/src/BlobGit.sol`, solc 0.8.28, via-ir,
//! optimizer 200 runs) as a bytecode constant.
//!
//! Deployment init code, so every backend's blob-git read test proves the *same* contract shape
//! and the same storage layout:
//!
//! ```text
//! slot 0  _repos          mapping(uint256 => Repo)
//! slot 1  refs            mapping(uint256 => mapping(bytes32 => bytes32))
//! slot 2  signers         mapping(uint256 => mapping(address => bool))
//! slot 3  usedNonce       mapping(uint256 => mapping(bytes32 => bool))
//! slot 4  _blobHashes     mapping(uint256 => bytes32[])
//! slot 5  _blobLocations  mapping(uint256 => uint256[])
//! ```

/// `BlobGit` deployment (init) bytecode, hex-encoded.
pub const BLOB_GIT_INIT_HEX: &str = concat!(
    "608080604052346015576110b2908161001a8239f35b5f80fdfe60806040526004361015610011575f80fd5b5f3560e0",
    "1c806305606b3a14610b345780631d444833146105e55780634a8047db146106ba5780635b5890801461061457806373",
    "501886146105e55780638bdf60631461051d5780639648e615146103c8578063b76270bc14610394578063b85657e814",
    "610368578063c920ba601461031f578063cafede22146101f7578063efd06bff14610183578063f698da251461016157",
    "63f9f2f79f146100b3575f80fd5b3461015d57602036600319011261015d575f60606040516100d381610c95565b8281",
    "5282602082015282604082015201526004355f525f602052608060405f206040519061010082610c95565b6001600160",
    "401b0360018060a01b038254169283815260026001840154936020830194855201549260ff6060604084019385871685",
    "52019460401c1615158452604051948552516020850152511660408301525115156060820152f35b5f80fd5b3461015d",
    "575f36600319011261015d57602061017b610d1d565b604051908152f35b3461015d57602036600319011261015d5760",
    "04355f52600460205260405f206040519081602082549182815201915f5260205f20905f5b8181106101e1576101dd85",
    "6101d181870382610cb0565b60405191829182610c30565b0390f35b82548452602090930192600192830192016101ba",
    "565b3461015d57602036600319011261015d57604051602081019033825260043560408201526040815261022a606082",
    "610cb0565b519020805f525f60205260ff600260405f20015460401c1661030d5760209060405161025581610c95565b",
    "3381528281015f81526001600160401b0380600260408501945f8652606081019460018652875f525f895260405f2091",
    "60018060a01b039051166bffffffffffffffffffffffff60a01b83541617825551600182015501935116166001600160",
    "401b031983541617825551151560ff60401b82549160401b169060ff60401b19161790556040515f8152817f564d5410",
    "28396644748ef593f5c6399d22433c5afa9e64df38dbf1c67500e80b843393a3604051908152f35b6375c170e160e01b",
    "5f5260045260245ffd5b3461015d57604036600319011261015d57610338610c7f565b6004355f52600260205260405f",
    "209060018060a01b03165f52602052602060ff60405f2054166040519015158152f35b3461015d576020366003190112",
    "61015d576004355f525f6020526020600160405f200154604051908152f35b3461015d576103a236610c69565b905f52",
    "600360205260405f20905f52602052602060ff60405f2054166040519015158152f35b3461015d576103d636610bdb56",
    "5b90825f525f60205260ff600260405f20015460401c161561050a5781156104fb57825f52600460205260405f20905f",
    "5b8381106104575750505080496104485760407f1327ec91b260ff7dd54b5732023d027b894fda59f326cf0a5ad34f00",
    "fb8eb495918151908152436020820152a2005b631fec674760e31b5f5260045ffd5b804980156104ec5761046a828685",
    "610ce8565b359084548210156104d95761047f8286610d08565b90549060031b1c036104c757906104bf6104a6600193",
    "885f52600560205260405f20610d08565b919091439083549060031b91821b915f19901b19161790565b905501610406",
    "565b638ffb611b60e01b5f5260045260245ffd5b50638ffb611b60e01b5f5260045260245ffd5b63fdac229f60e01b5f",
    "5260045ffd5b6354b434b560e11b5f5260045ffd5b826375c170e160e01b5f5260045260245ffd5b3461015d57606036",
    "600319011261015d57600435610539610c7f565b906044359182151580930361015d57815f525f60205260405f2060ff",
    "600282015460401c161561050a57546001600160a01b031633036105d25760207f3b95cdee125e9a32eac456674b6df4",
    "e579c148d3ac0a1bc239e4ed9aaf642fcd91835f526002825260405f2060018060a01b0382165f52825260405f2060ff",
    "1981541660ff871617905560405194855260018060a01b031693a3005b506309acb99760e31b5f5260045260245ffd5b",
    "3461015d576105f336610c69565b905f52600160205260405f20905f52602052602060405f2054604051908152f35b34",
    "61015d57602036600319011261015d576004355f52600560205260405f20604051806020835491828152019081935f52",
    "60205f20905f5b8181106106a45750505081610662910382610cb0565b60405191829160208301906020845251809152",
    "6040830191905f5b81811061068b575050500390f35b825184528594506020938401939092019160010161067d565b82",
    "5484526020909301926001928301920161064c565b3461015d5760e036600319011261015d5760243560043560016001",
    "60401b03821161015d573660238301121561015d578160040135906001600160401b03821161015d5760248301926024",
    "36918460061b01011161015d57604435906064359060c435936001600160401b03851161015d57366023860112156101",
    "5d578460040135926001600160401b03841161015d576024860195602485369201011161015d57825f525f6020526040",
    "5f2093600285019660ff885460401c1615610b215783156104fb576084354211801590610b15575b610ad357845f5260",
    "0360205260405f20835f5260205260ff60405f205416610b065760405160208101908560408201602084525260608101",
    "818c915f5b898110610ae257506107e5925003601f198101835282610cb0565b51902060405160208101917f9d9c75ba",
    "3a61ec9b7d73b29b9f1070dc6ead297ca34fb4d6078e3b7f2ba938f68352876040830152606082015288608082015284",
    "60a082015260a0815261083960c082610cb0565b519020610844610d1d565b9060405190602082019261190160f01b84",
    "52602283015260428201526042815261086f606282610cb0565b5190209161088881838560018060a01b038b5416610d",
    "db565b15610a9b575b505050825f52600360205260405f20905f5260205260405f20600160ff198254161790555f9582",
    "5f52600460205260405f2092805f52600560205260405f2095815f52600460205260405f208054905f815581610a7d57",
    "5b5050815f52600560205260405f208054905f815581610a5f575b50505f985b89498015610995578654600160401b81",
    "10156109815761092e81600161094493018a5589610d08565b819391549060031b91821b915f19901b19161790565b90",
    "558754600160401b8110156109815761097b9161096e6104a683600161097595018d558c610d08565b905561106e565b",
    "9961106e565b98610905565b634e487b7160e01b5f52604160045260245ffd5b509450878686156104ec576001018290",
    "55805467ffffffffffffffff1916426001600160401b03161790555f5b8481106109d457602086604051908152f35b80",
    "60206109e46001938888610cf8565b0135845f528260205260405f206109fc838989610cf8565b355f5260205260405f",
    "2055610a12818787610cf8565b35847ffb3bd770766e32aaddbae407191fadf5e964aa2157603cb5c3059f09a2e9340c",
    "60606020610a44868c8c610cf8565b01356040519081528760208201528b6040820152a3016109c2565b5f5260205f20",
    "908101905b81811015610900575f8155600101610a6a565b5f5260205f20908101905b818110156108e6575f81556001",
    "01610a88565b610ab191865f52600260205260405f2093610faf565b60018060a01b03165f5260205260ff60405f2054",
    "1615610ad35787808061088e565b635cd5d23360e01b5f5260045ffd5b91506040806001928535815260208601356020",
    "8201520193019101918391926107ca565b631f6d5aef60e01b5f5260045ffd5b5060a43542101561078d565b846375c1",
    "70e160e01b5f5260045260245ffd5b3461015d57610b4236610bdb565b9190610b4d83610cd1565b92610b5b60405194",
    "85610cb0565b808452601f19610b6a82610cd1565b013660208601375f5b818110610b8857604051806101dd8782610c",
    "30565b835f52600160205260405f20610b9f828486610ce8565b355f5260205260405f2054908551811015610bc75760",
    "019160208260051b8801015201610b73565b634e487b7160e01b5f52603260045260245ffd5b60406003198201126101",
    "5d57600435916024356001600160401b03811161015d5760040182601f8201121561015d578035926001600160401b03",
    "841161015d576020808301928560051b01011161015d579190565b60206040818301928281528451809452019201905f",
    "5b818110610c535750505090565b8251845260209384019390920191600101610c46565b604090600319011261015d57",
    "6004359060243590565b602435906001600160a01b038216820361015d57565b608081019081106001600160401b0382",
    "111761098157604052565b90601f801991011681019081106001600160401b0382111761098157604052565b60016001",
    "60401b0381116109815760051b60200190565b9190811015610bc75760051b0190565b9190811015610bc75760061b01",
    "90565b8054821015610bc7575f5260205f2001905f90565b60405160208101907f8b73c3c69bb8fe3d512ecc4cf759cc",
    "79239f7b179b0ffacaa9a75d522b39400f82527f73bed78597098a5b4d5719a906e00b125a9f052b9176b09d09523ba2",
    "0c4085e560408201527fc89efdaa54c0f20c7adf612882df0950f5a951637e0307cdcb4c672f298b8bc6606082015246",
    "60808201523060a082015260a08152610daf60c082610cb0565b51902090565b60ff601b9116019060ff8211610dc757",
    "565b634e487b7160e01b5f52601160045260245ffd5b6001600160a01b03811693919291908415610eb057803b610edc",
    "5750604103610ed55760208101359060408101355f1a90601b8210610ec5575b60ff8216601b8114159081610eb9575b",
    "50610eb0576fa2a8918ca85bafe22016d0b997e4df60600160ff1b038311610eb057610e775f93602095604051948594",
    "3591859094939260ff6060936080840197845216602083015260408201520152565b838052039060015afa15610ea557",
    "5f516001600160a01b0316801515919082610e9f57505090565b14919050565b6040513d5f823e3d90fd5b5050505050",
    "5f90565b601c915014155f610e25565b90610ecf90610db5565b90610e15565b5050505f90565b915f945090610f3460",
    "84869593836040519485926020840197630b135d3f60e11b895260248501526040604485015281606485015284840137",
    "87838284010152601f801991011681010301601f198101835282610cb0565b51915afa3d15610fa8573d600160016040",
    "1b0381116109815760405190610f65601f8201601f191660200183610cb0565b81523d5f602083013e5b81610f9a575b",
    "81610f7e575090565b905060208180518101031261015d5760200151631626ba7e1490565b905060208151101590610f",
    "75565b6060610f6f565b91604019016110685760208101359060408101355f1a90601b8210611058575b60ff8216601b",
    "811415908161104c575b50611044576fa2a8918ca85bafe22016d0b997e4df60600160ff1b038311611044576110315f",
    "936020956040519485943591859094939260ff6060936080840197845216602083015260408201520152565b83805203",
    "9060015afa15610ea5575f5190565b505050505f90565b601c915014155f610fdf565b9061106290610db5565b90610f",
    "cf565b50505f90565b5f198114610dc7576001019056fea264697066735822122078ccacd59388827fc06aad3b208d47",
    "9f46d254272c26e27d98ad7e458ff3f7a164736f6c634300081c0033"
);

/// Decodes [`BLOB_GIT_INIT_HEX`] into deployment bytecode.
pub fn blob_git_init() -> Vec<u8> {
    let hex = BLOB_GIT_INIT_HEX.as_bytes();
    assert!(hex.len() % 2 == 0, "odd-length hex");
    (0..hex.len() / 2)
        .map(|i| {
            let hi = (hex[i * 2] as char).to_digit(16).expect("bad hex digit") as u8;
            let lo = (hex[i * 2 + 1] as char)
                .to_digit(16)
                .expect("bad hex digit") as u8;
            (hi << 4) | lo
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn bytecode_decodes() {
        let bytes = super::blob_git_init();
        assert_eq!(bytes.len(), 4300);
        // the init code starts with a PUSH1..CODECOPY prologue
        assert_eq!(bytes[0], 0x60);
    }
}

// --- the shared blob-git read vector (all three backend tests use this one) ---------------

use alloy::network::TransactionBuilder;
use alloy::providers::{Provider, ext::AnvilApi};
use alloy::rpc::types::TransactionRequest;
use alloy_primitives::{Address, B256, Bytes, U256, b256, keccak256};
use alloy_sol_types::SolCall;

/// The JS/TS `BlobGit` repo name used by the vector ("repo" padded to bytes32).
pub const REPO_NAME: B256 =
    b256!("7265706f00000000000000000000000000000000000000000000000000000000");

/// The ref names the vector proves.
pub fn ref_names() -> Vec<B256> {
    vec![
        b256!("1111111111111111111111111111111111111111111111111111111111111111"),
        b256!("2222222222222222222222222222222222222222222222222222222222222222"),
    ]
}

/// The commits the vector's refs resolve to (same order as [`ref_names`]).
pub fn commits() -> Vec<B256> {
    vec![
        b256!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        b256!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    ]
}

/// The repo's anchor root in the vector.
pub fn anchor_root() -> B256 {
    b256!("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
}

/// The repo's single blob versioned hash in the vector.
pub fn blob_hash() -> B256 {
    b256!("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")
}

/// Solidity mapping slot for a `uint256` key: `keccak256(abi.encode(key, slot))`.
pub fn mapping_slot_u256(key: U256, slot: u64) -> U256 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&key.to_be_bytes::<32>());
    buf[32..].copy_from_slice(&U256::from(slot).to_be_bytes::<32>());
    U256::from_be_bytes::<32>(keccak256(buf).0)
}

/// Solidity nested mapping slot: `keccak256(abi.encode(key2, keccak256(abi.encode(key1, slot))))`.
pub fn nested_mapping_slot(key1: U256, key2: B256, slot: u64) -> U256 {
    let inner = mapping_slot_u256(key1, slot);
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(key2.as_slice());
    buf[32..].copy_from_slice(&inner.to_be_bytes::<32>());
    U256::from_be_bytes::<32>(keccak256(buf).0)
}

/// `uint256(keccak256(abi.encode(owner, bytes32 name)))` — the `BlobGit` repo id derivation.
pub fn repo_id(owner: Address, name: B256) -> U256 {
    let mut buf = [0u8; 64];
    buf[12..32].copy_from_slice(owner.as_slice());
    buf[32..].copy_from_slice(name.as_slice());
    U256::from_be_bytes::<32>(keccak256(buf).0)
}

alloy::sol! {
    #[derive(Debug)]
    contract BlobGit {
        struct Repo {
            address owner;
            bytes32 anchorRoot;
            uint64 updatedAt;
            bool exists;
        }

        function createRepo(bytes32 name) external returns (uint256 repoId);
        function refsBatch(uint256 repoId, bytes32[] names) external view returns (bytes32[] out);
        function repoOf(uint256 repoId) external view returns (Repo memory);
        function blobAnchorOf(uint256 repoId) external view returns (bytes32);
        function blobHashesOf(uint256 repoId) external view returns (bytes32[] memory);
    }
}

/// The seeded vector: a deployed `BlobGit` with one repo, two refs, an anchor and a blob hash.
#[derive(Debug, Clone)]
pub struct BlobGitVector {
    /// The deployed `BlobGit` address.
    pub contract: Address,
    /// The repo id (`uint256(keccak256(abi.encode(owner, REPO_NAME)))`).
    pub repo_id: U256,
    /// The ref names (see [`ref_names`]).
    pub ref_names: Vec<B256>,
    /// The commits (see [`commits`]).
    pub commits: Vec<B256>,
    /// The anchor root (see [`anchor_root`]).
    pub anchor_root: B256,
    /// The blob hashes (see [`blob_hash`]).
    pub blob_hashes: Vec<B256>,
    /// The block the vector was pinned at.
    pub block_number: u64,
    /// The block hash of [`Self::block_number`].
    pub block_hash: B256,
    /// The chain spec the vector was pinned against.
    pub chain_id: u64,
}

/// Deploys the pinned `BlobGit` and seeds the vector's state, returning the pinned read target.
///
/// `signer` is the account `createRepo` is sent from (anvil's first funded account); the repo id
/// is derived from `(signer, REPO_NAME)`. The caller keeps the provider (dropping it stops
/// anvil).
pub async fn seed_blobgit<P: Provider<alloy::network::Ethereum>>(
    provider: P,
    signer: Address,
    chain_id: u64,
) -> anyhow::Result<BlobGitVector> {
    let mut deploy = TransactionRequest::default();
    deploy.set_deploy_code(blob_git_init());
    let receipt = provider
        .send_transaction(deploy)
        .await?
        .get_receipt()
        .await?;
    anyhow::ensure!(receipt.status(), "BlobGit deployment failed");
    let contract = receipt
        .contract_address
        .ok_or_else(|| anyhow::anyhow!("no contract address"))?;

    // createRepo proves the ABI + derives the repo id from (owner, name)
    let create = BlobGit::createRepoCall { name: REPO_NAME }.abi_encode();
    provider
        .send_transaction(
            TransactionRequest::default()
                .from(signer)
                .to(contract)
                .input(Bytes::from(create).into()),
        )
        .await?
        .watch()
        .await?;
    let repo = repo_id(signer, REPO_NAME);
    // the derived id must match the contract's own
    let onchain = provider
        .call(
            TransactionRequest::default()
                .to(contract)
                .input(Bytes::from(BlobGit::repoOfCall { repoId: repo }.abi_encode()).into()),
        )
        .await?;
    let decoded = BlobGit::repoOfCall::abi_decode_returns(&onchain)?;
    anyhow::ensure!(decoded.exists, "repo must exist after createRepo");

    let names = ref_names();
    let cs = commits();
    let anchor = anchor_root();
    let hashes = vec![blob_hash()];

    for (name, commit) in names.iter().zip(cs.iter()) {
        // refs at slot 1: mapping(uint256 => mapping(bytes32 => bytes32))
        let slot = nested_mapping_slot(repo, *name, 1);
        provider
            .anvil_set_storage_at(contract, slot, *commit)
            .await?;
    }
    // _repos at slot 0: Repo { address owner; bytes32 anchorRoot; uint64 updatedAt; bool exists }
    let struct_base = mapping_slot_u256(repo, 0);
    // base+1 holds anchorRoot
    provider
        .anvil_set_storage_at(contract, struct_base + U256::from(1), anchor)
        .await?;
    // _blobHashes at slot 4: mapping(uint256 => bytes32[]); length at keccak256(repo, 4)
    let len_slot = mapping_slot_u256(repo, 4);
    provider
        .anvil_set_storage_at(contract, len_slot, B256::from(U256::from(hashes.len())))
        .await?;
    let elem_base = U256::from_be_bytes::<32>(keccak256(len_slot.to_be_bytes::<32>()).0);
    for (i, h) in hashes.iter().enumerate() {
        provider
            .anvil_set_storage_at(contract, elem_base + U256::from(i), *h)
            .await?;
    }
    // mine so the seeded state lands in a block the oracle can resolve
    provider.anvil_mine(Some(1), None).await?;

    let block_number = provider.get_block_number().await?;
    let block = provider
        .get_block_by_number(block_number.into())
        .await?
        .ok_or_else(|| anyhow::anyhow!("block {block_number} not found"))?;
    let block_hash = block.header.hash;

    let _ = chain_id;
    Ok(BlobGitVector {
        contract,
        repo_id: repo,
        ref_names: names,
        commits: cs,
        anchor_root: anchor,
        blob_hashes: hashes,
        block_number,
        block_hash,
        chain_id,
    })
}

impl BlobGitVector {
    /// The chain spec the vector was pinned against.
    pub fn chain_spec(&self) -> &'static steel_core::ethereum::EthChainSpec {
        steel_core::ethereum::EthChainSpec::from_chain_id(self.chain_id)
            .expect("vector has an unknown chain id")
    }

    /// The `Steel.sol` commitment for the vector's pinned block (version 0, block commitment).
    pub fn commitment(&self) -> steel_core::Commitment {
        steel_core::Commitment::new(
            0,
            self.block_number,
            self.block_hash,
            self.chain_spec().digest(),
        )
    }

    /// The full expected journal: `commitment.abi_encode() || expected_tail()`.
    pub fn expected_journal(&self) -> Vec<u8> {
        let mut out = self.commitment().abi_encode();
        out.extend_from_slice(&expected_tail(self));
        out
    }
}

/// The expected read tail for the seeded vector: `abi_encode_params(repoId, anchorRoot,
/// refNames, commits, blobHashes)`.
pub fn expected_tail(v: &BlobGitVector) -> Vec<u8> {
    use alloy_sol_types::SolValue;
    (
        v.repo_id,
        v.anchor_root,
        v.ref_names.clone(),
        v.commits.clone(),
        v.blob_hashes.clone(),
    )
        .abi_encode_params()
}

/// Decodes a journal of the blob-git read guest: the first 96 bytes are the `Steel.sol`
/// commitment, the rest is the read tail. Returns the commitment and the decoded tail fields.
pub fn decode_journal(
    journal: &[u8],
) -> anyhow::Result<(
    steel_core::Commitment,
    U256,
    B256,
    Vec<B256>,
    Vec<B256>,
    Vec<B256>,
)> {
    use alloy_sol_types::SolValue;
    anyhow::ensure!(journal.len() > 96, "journal must carry the read tail");
    let commitment = steel_core::Commitment::abi_decode(&journal[..96])?;
    let (repo, anchor, names, commits, hashes): (U256, B256, Vec<B256>, Vec<B256>, Vec<B256>) =
        SolValue::abi_decode_params(&journal[96..])?;
    Ok((commitment, repo, anchor, names, commits, hashes))
}

/// Asserts a journal matches the seeded vector: commitment binds the pinned block, and the tail
/// carries exactly the seeded refs/anchor/blob hashes.
pub fn assert_journal_matches_vector(journal: &[u8], v: &BlobGitVector) -> anyhow::Result<()> {
    let (commitment, repo, anchor, names, commits, hashes) = decode_journal(journal)?;
    anyhow::ensure!(commitment.digest == v.block_hash, "commitment block hash");
    anyhow::ensure!(
        commitment.id == U256::from(v.block_number),
        "commitment block number"
    );
    anyhow::ensure!(
        commitment.configID == v.chain_spec().digest(),
        "commitment configID"
    );
    anyhow::ensure!(repo == v.repo_id, "repoId in tail");
    anyhow::ensure!(anchor == v.anchor_root, "anchorRoot in tail");
    anyhow::ensure!(names == v.ref_names, "refNames in tail");
    anyhow::ensure!(commits == v.commits, "commits in tail");
    anyhow::ensure!(hashes == v.blob_hashes, "blobHashes in tail");
    anyhow::ensure!(
        journal[96..] == expected_tail(v),
        "tail must equal abi_encode_params(...)"
    );
    Ok(())
}
