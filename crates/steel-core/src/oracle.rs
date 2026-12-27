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

//! Guest ↔ host oracle protocol for in-VM chain-state fetching ("state syscall").
//!
//! Instead of the host pre-executing every contract call (preflight) and serializing the
//! resulting [`EthEvmInput`], the guest pulls state *through the zkVM* using a backend-provided
//! [`OracleTransport`]:
//!
//! 1. [`EthOracleEnv::init`] resolves the commitment block header and [`Commitment`].
//! 2. The guest executes the app against the recording [`OracleDb`]; every account, storage,
//!    blockhash, and log access is lazily answered by the host (raw values, no proofs).
//! 3. [`EthOracleEnv::finalize`] requests the full proof-carrying [`EthEvmInput`] for exactly the
//!    served access set (the host records what it served) and validates it, yielding the regular
//!    guest [`EvmEnv`]. The app then re-executes against this validated environment.
//!
//! Soundness: all oracle responses are untrusted. The commitment binds the block hash, and
//! `into_env` validates every proof against the committed header. If the host lied during the
//! recording pass, the validated pass either fails (missing state) or commits different results;
//! the journal always reflects validated state.
//!
//! v1 supports Ethereum mainnet-style chains and block-hash commitments only.

use crate::{
    CallError, CallOutcome, Commitment, CommitmentVersion, Contract, EvmBlockHeader, EvmFactory,
    ethereum::{EthBlockHeader, EthCallError, EthChainSpec, EthEvmFactory, EthEvmInput},
    state::{StateDb, WrapStateDb},
};
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;
use alloy_primitives::{Address, B256, Bytes, Log, Sealable, Sealed, U256, map::HashMap};
use alloy_rpc_types::Filter;
use alloy_sol_types::{SolCall, SolType};
use core::{convert::Infallible, fmt::Debug, marker::PhantomData};
use revm::{
    Database as RevmDatabase,
    context::result::{ExecutionResult, ResultAndState, SuccessReason},
    state::{AccountInfo, Bytecode},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

/// Block identifier for [`EthOracleEnv::init`] requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OracleBlockId {
    /// The most recent block in the canonical chain observed by the node.
    #[default]
    Latest,
    /// The parent of the most recent block (`latest - 1`).
    Parent,
    /// The most recent "safe" block.
    Safe,
    /// The most recent finalized block.
    Finalized,
    /// A specific block number.
    Number(u64),
}

/// A query sent from the guest to the host oracle.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)] // Init is sent once; boxing would complicate the codec
pub enum OracleQuery {
    /// Resolve the commitment block and return its header and [`Commitment`].
    Init { block: OracleBlockId },
    /// `eth_getTransactionCount` + `eth_getBalance` + `eth_getCode` at the commitment block.
    Basic(Address),
    /// `eth_getStorageAt` at the commitment block.
    Storage { address: Address, index: U256 },
    /// Hash of the given block number (ancestor of the commitment block).
    BlockHash(u64),
    /// `eth_getLogs` at the commitment block.
    Logs(Filter),
    /// Request the proof-carrying [`EthEvmInput`] for exactly the accesses served so far.
    Finalize,
}

/// Raw account data served for [`OracleQuery::Basic`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OracleAccountData {
    /// Account nonce.
    pub nonce: u64,
    /// Account balance.
    pub balance: U256,
    /// Deployed bytecode (empty for EOAs).
    pub code: Bytes,
}

/// A response sent from the host oracle to the guest.
#[derive(Clone, Serialize, Deserialize)]
pub enum OracleResponse {
    /// Response to [`OracleQuery::Init`].
    Init {
        header: EthBlockHeader,
        commit: Commitment,
    },
    /// Response to [`OracleQuery::Basic`].
    Basic(OracleAccountData),
    /// Response to [`OracleQuery::Storage`].
    Storage(U256),
    /// Response to [`OracleQuery::BlockHash`].
    BlockHash(B256),
    /// Response to [`OracleQuery::Logs`].
    Logs(Vec<Log>),
    /// Response to [`OracleQuery::Finalize`].
    Finalize(EthEvmInput),
}

impl Debug for OracleResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Init { header, commit } => f
                .debug_struct("Init")
                .field("header", header)
                .field("commit", commit)
                .finish(),
            Self::Basic(data) => f.debug_tuple("Basic").field(data).finish(),
            Self::Storage(value) => f.debug_tuple("Storage").field(value).finish(),
            Self::BlockHash(hash) => f.debug_tuple("BlockHash").field(hash).finish(),
            Self::Logs(logs) => f.debug_tuple("Logs").field(logs).finish(),
            Self::Finalize(_) => f.write_str("Finalize(..)"),
        }
    }
}

/// Error type for the oracle protocol (guest side).
#[derive(Debug, thiserror::Error)]
pub enum OracleError {
    /// The wire codec failed to encode or decode a message.
    #[error("oracle codec error: {0}")]
    Codec(String),
    /// The transport (VM channel) failed.
    #[error("oracle transport error: {0}")]
    Transport(String),
    /// The host returned a response that does not match the query.
    #[error("unexpected oracle response")]
    UnexpectedResponse,
    /// The init response failed validation against the chain spec.
    #[error("invalid oracle init response: {0}")]
    InvalidInit(String),
}

impl revm::database::DBErrorMarker for OracleError {}

impl From<Infallible> for OracleError {
    fn from(value: Infallible) -> Self {
        match value {}
    }
}

/// Wire codec for the oracle protocol.
///
/// The production default is [`CborCodec`] (canonical, self-describing); [`PostcardCodec`] is
/// intended for tests and cross-backend conformance fixtures. A backend may substitute any
/// other implementation (including the VM's native serde API).
pub trait OracleCodec {
    /// Encodes a value to bytes.
    fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, OracleError>;
    /// Decodes a value from bytes.
    fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, OracleError>;
}

/// CBOR codec (production default), backed by `ciborium`.
#[cfg(feature = "codec-cbor")]
#[derive(Debug, Clone, Copy, Default)]
pub struct CborCodec;

#[cfg(feature = "codec-cbor")]
impl OracleCodec for CborCodec {
    fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, OracleError> {
        let mut buf = Vec::new();
        ciborium::into_writer(value, &mut buf)
            .map_err(|err| OracleError::Codec(err.to_string()))?;
        Ok(buf)
    }

    fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, OracleError> {
        ciborium::from_reader(bytes).map_err(|err| OracleError::Codec(err.to_string()))
    }
}

/// Postcard codec, intended for tests and cross-backend conformance fixtures.
#[cfg(feature = "codec-postcard")]
#[derive(Debug, Clone, Copy, Default)]
pub struct PostcardCodec;

#[cfg(feature = "codec-postcard")]
impl OracleCodec for PostcardCodec {
    fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, OracleError> {
        postcard::to_allocvec(value).map_err(|err| OracleError::Codec(err.to_string()))
    }

    fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, OracleError> {
        postcard::from_bytes(bytes).map_err(|err| OracleError::Codec(err.to_string()))
    }
}

/// The VM-specific channel used by the guest to reach the host oracle.
///
/// Each zkVM backend implements this once (risc0: a `slice_io` syscall channel; Ziren: a host
/// syscall/stdin extension; Airbender: the CSR non-determinism oracle).
pub trait OracleTransport {
    /// Sends an encoded [`OracleQuery`] and returns the encoded [`OracleResponse`].
    fn roundtrip(&mut self, request: &[u8]) -> Result<Vec<u8>, OracleError>;
}

/// A recording [`RevmDatabase`] backed by an [`OracleTransport`].
///
/// Serves real (but unvalidated) values from the host so the EVM can execute; the served values
/// are cached, and the host records the corresponding access set for [`OracleQuery::Finalize`].
struct OracleDb<T, C> {
    transport: T,
    block: B256,
    accounts: HashMap<Address, Option<AccountInfo>>,
    storage: HashMap<(Address, U256), U256>,
    contracts: HashMap<B256, Bytecode>,
    block_hashes: HashMap<u64, B256>,
    _codec: PhantomData<C>,
}

impl<T, C> Debug for OracleDb<T, C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OracleDb")
            .field("block", &self.block)
            .field("accounts", &self.accounts.len())
            .field("storage", &self.storage.len())
            .finish_non_exhaustive()
    }
}

impl<T: OracleTransport, C: OracleCodec> OracleDb<T, C> {
    fn new(transport: T, block: B256) -> Self {
        Self {
            transport,
            block,
            accounts: Default::default(),
            storage: Default::default(),
            contracts: Default::default(),
            block_hashes: Default::default(),
            _codec: PhantomData,
        }
    }

    fn query(&mut self, query: OracleQuery) -> Result<OracleResponse, OracleError> {
        let request = C::encode(&query)?;
        let response = self.transport.roundtrip(&request)?;
        C::decode(&response)
    }
}

impl<T: OracleTransport, C: OracleCodec> RevmDatabase for OracleDb<T, C> {
    type Error = OracleError;

    fn basic(&mut self, address: Address) -> Result<Option<AccountInfo>, Self::Error> {
        if let Some(info) = self.accounts.get(&address) {
            return Ok(info.clone());
        }
        let OracleResponse::Basic(data) = self.query(OracleQuery::Basic(address))? else {
            return Err(OracleError::UnexpectedResponse);
        };
        // in the EVM, emptiness is treated as equivalent to nonexistence
        if data.nonce == 0 && data.balance.is_zero() && data.code.is_empty() {
            self.accounts.insert(address, None);
            return Ok(None);
        }
        let bytecode = Bytecode::new_raw(data.code.clone());
        let code_hash = bytecode.hash_slow();
        // sanity: non-empty code must not hash to the empty-code hash (catches codec issues)
        if !data.code.is_empty() {
            assert_ne!(
                code_hash,
                alloy_primitives::KECCAK256_EMPTY,
                "code hash mismatch"
            );
        }
        self.contracts.insert(code_hash, bytecode);
        let info = AccountInfo {
            nonce: data.nonce,
            balance: data.balance,
            code_hash,
            account_id: None,
            code: None, // will be queried later using code_by_hash
        };
        self.accounts.insert(address, Some(info.clone()));
        Ok(Some(info))
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        if code_hash == alloy_primitives::KECCAK256_EMPTY {
            return Ok(Bytecode::new());
        }
        // this works because `basic` is always called first
        let code = self
            .contracts
            .get(&code_hash)
            .expect("`basic` must be called first for the corresponding account");
        Ok(code.clone())
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, Self::Error> {
        if let Some(value) = self.storage.get(&(address, index)) {
            return Ok(*value);
        }
        let OracleResponse::Storage(value) = self.query(OracleQuery::Storage { address, index })?
        else {
            return Err(OracleError::UnexpectedResponse);
        };
        self.storage.insert((address, index), value);
        Ok(value)
    }

    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        if let Some(hash) = self.block_hashes.get(&number) {
            return Ok(*hash);
        }
        let OracleResponse::BlockHash(hash) = self.query(OracleQuery::BlockHash(number))? else {
            return Err(OracleError::UnexpectedResponse);
        };
        self.block_hashes.insert(number, hash);
        Ok(hash)
    }
}

impl<T: OracleTransport, C: OracleCodec> crate::EvmDatabase for OracleDb<T, C> {
    fn logs(&mut self, filter: Filter) -> Result<Vec<Log>, Self::Error> {
        assert_eq!(
            filter.get_block_hash(),
            Some(self.block),
            "filter must match the commitment block"
        );
        let OracleResponse::Logs(logs) = self.query(OracleQuery::Logs(filter))? else {
            return Err(OracleError::UnexpectedResponse);
        };
        Ok(logs)
    }
}

/// A guest EVM environment backed by the state oracle (recording pass).
///
/// See the [module-level documentation](self) for the full protocol.
#[derive(Debug)]
pub struct EthOracleEnv<T, C> {
    db: OracleDb<T, C>,
    chain_spec: EthChainSpec,
    header: Sealed<EthBlockHeader>,
    commit: Commitment,
}

impl<T: OracleTransport, C: OracleCodec> EthOracleEnv<T, C> {
    /// Initializes the oracle environment, resolving the commitment block with the host.
    ///
    /// The returned header and commitment are validated against `chain_spec` (config ID, block
    /// number, and `commit.digest == hash(header)`), but NOT against any trusted chain state —
    /// that binding happens on-chain in `Steel.sol`, exactly as with the preflight flow.
    pub fn init(
        chain_spec: EthChainSpec,
        block: OracleBlockId,
        transport: T,
    ) -> Result<Self, OracleError> {
        let mut db = OracleDb::new(transport, B256::ZERO);
        let OracleResponse::Init { header, commit } = db.query(OracleQuery::Init { block })? else {
            return Err(OracleError::UnexpectedResponse);
        };
        let header = header.seal_slow();
        let (id, version) = commit.decode_id();
        if version != CommitmentVersion::Block as u16 {
            return Err(OracleError::InvalidInit(format!(
                "unsupported commitment version {version}"
            )));
        }
        if id != U256::from(header.number()) {
            return Err(OracleError::InvalidInit(
                "commitment block number mismatch".into(),
            ));
        }
        if commit.digest != header.seal() {
            return Err(OracleError::InvalidInit(
                "commitment digest is not the header hash".into(),
            ));
        }
        if commit.configID != chain_spec.digest() {
            return Err(OracleError::InvalidInit(
                "commitment config ID mismatch".into(),
            ));
        }
        db.block = header.seal();
        Ok(Self {
            db,
            chain_spec,
            header,
            commit,
        })
    }

    /// Returns the [Commitment] of this environment.
    pub fn commitment(&self) -> &Commitment {
        &self.commit
    }

    /// Finalizes the oracle session: fetches and validates the proofs for all served accesses.
    ///
    /// The returned environment is the regular validated guest environment; the app closure
    /// must be re-executed against it (see the module-level docs).
    pub fn finalize(mut self) -> Result<EthEvmEnv<StateDb, Commitment>, OracleError> {
        let OracleResponse::Finalize(input) = self.db.query(OracleQuery::Finalize)? else {
            return Err(OracleError::UnexpectedResponse);
        };
        let env = input.into_env(&self.chain_spec);
        if env.commitment() != &self.commit {
            return Err(OracleError::InvalidInit(
                "finalized commitment does not match init commitment".into(),
            ));
        }
        Ok(env)
    }
}

/// Application-facing view of a guest EVM environment, abstracting over the recording
/// ([`EthOracleEnv`]) and validated ([`EvmEnv`]) phases.
///
/// Write the app logic once as a function generic over `SteelGuestEnv` and run it twice: once
/// against the oracle environment (recording) and once against the validated environment.
pub trait SteelGuestEnv {
    /// Executes a [SolCall] against the environment, mirroring `Contract::call_builder().call()`.
    fn call<S: SolCall>(&mut self, address: Address, call: &S) -> Result<S::Return, EthCallError>;
    /// Executes a **raw** call (`data` → target `address`) with an explicit `gas_limit`, and
    /// reports the EVM's outcome instead of decoding a return type.
    ///
    /// The gas limit is honoured verbatim: this is `eth_call` semantics, not a real transaction,
    /// so a guest may give the call far more gas than any Ethereum transaction could carry (the
    /// Osaka EIP-7825 per-transaction cap is lifted for these calls). Use this when the call has
    /// no Solidity ABI at hand, or when a failure (revert / halt) is itself the thing to prove.
    fn call_raw(
        &mut self,
        address: Address,
        data: Bytes,
        gas_limit: u64,
    ) -> Result<CallOutcome, EthCallError>;
    /// Returns all logs matching the [Filter] at the commitment block.
    fn logs(&mut self, filter: Filter) -> Result<Vec<Log>, OracleError>;
}

impl<T: OracleTransport, C: OracleCodec> SteelGuestEnv for EthOracleEnv<T, C> {
    fn call<S: SolCall>(&mut self, address: Address, call: &S) -> Result<S::Return, EthCallError> {
        let tx = EthEvmFactory::new_tx(address, call.abi_encode().into());
        let spec_id = *self
            .chain_spec
            .active_fork(self.header.number(), self.header.timestamp())
            .expect("chain spec must cover the commitment block");
        let mut evm = EthEvmFactory::create_evm(
            WrapOracleDb::new(&mut self.db, &self.header),
            self.chain_spec.chain_id,
            spec_id,
            self.header.inner(),
        );
        // mirrors the private `call` in crate::contract
        let ResultAndState { result, .. } = evm
            .transact_raw(tx)
            .map_err(|err| CallError::EvmError(err.into()))?;
        let output = match result {
            ExecutionResult::Success { reason, output, .. } => {
                if S::ReturnTuple::ENCODED_SIZE != Some(0) && reason == SuccessReason::Stop {
                    return Err(CallError::NoReturn);
                } else {
                    output
                }
            }
            ExecutionResult::Revert { output, .. } => return Err(CallError::Reverted(output)),
            ExecutionResult::Halt { reason, .. } => return Err(CallError::Halted(reason)),
        };
        S::abi_decode_returns(output.data()).map_err(CallError::AbiError)
    }

    fn call_raw(
        &mut self,
        address: Address,
        data: Bytes,
        gas_limit: u64,
    ) -> Result<CallOutcome, EthCallError> {
        let mut tx = EthEvmFactory::new_tx(address, data);
        tx.gas_limit = gas_limit;
        let spec_id = *self
            .chain_spec
            .active_fork(self.header.number(), self.header.timestamp())
            .expect("chain spec must cover the commitment block");
        let mut evm = EthEvmFactory::create_evm(
            WrapOracleDb::new(&mut self.db, &self.header),
            self.chain_spec.chain_id,
            spec_id,
            self.header.inner(),
        );
        crate::contract::transact_outcome::<_, EthEvmFactory>(tx, &mut evm)
    }

    fn logs(&mut self, filter: Filter) -> Result<Vec<Log>, OracleError> {
        crate::EvmDatabase::logs(&mut self.db, filter)
    }
}

impl SteelGuestEnv for EthEvmEnv<StateDb, Commitment> {
    fn call<S: SolCall>(&mut self, address: Address, call: &S) -> Result<S::Return, EthCallError> {
        Contract::new(address, &*self).call_builder(call).try_call()
    }

    fn call_raw(
        &mut self,
        address: Address,
        data: Bytes,
        gas_limit: u64,
    ) -> Result<CallOutcome, EthCallError> {
        let mut tx = EthEvmFactory::new_tx(address, data);
        tx.gas_limit = gas_limit;
        let mut evm = EthEvmFactory::create_evm(
            WrapStateDb::new(self.db(), &self.header),
            self.chain_id,
            self.spec_id,
            self.header.inner(),
        );
        crate::contract::transact_outcome::<_, EthEvmFactory>(tx, &mut evm)
    }

    fn logs(&mut self, filter: Filter) -> Result<Vec<Log>, OracleError> {
        Ok(crate::EvmDatabase::logs(
            &mut WrapStateDb::new(self.db(), &self.header),
            filter,
        )?)
    }
}

use crate::ethereum::EthEvmEnv;
use crate::state::WrapOracleDb;
use alloy_evm::Evm;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "codec-cbor")]
    #[test]
    fn cbor_query_roundtrip() {
        let query = OracleQuery::Storage {
            address: Address::repeat_byte(0x42),
            index: U256::from(7),
        };
        let bytes = CborCodec::encode(&query).unwrap();
        let decoded: OracleQuery = CborCodec::decode(&bytes).unwrap();
        assert!(matches!(decoded, OracleQuery::Storage { index, .. } if index == U256::from(7)));
    }

    #[cfg(feature = "codec-postcard")]
    #[test]
    fn postcard_query_roundtrip() {
        let query = OracleQuery::BlockHash(123456);
        let bytes = PostcardCodec::encode(&query).unwrap();
        let decoded: OracleQuery = PostcardCodec::decode(&bytes).unwrap();
        assert!(matches!(decoded, OracleQuery::BlockHash(123456)));
    }
}
