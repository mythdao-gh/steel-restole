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

//! Host side of the guest ↔ host state oracle protocol ("state syscall").
//!
//! [`EthOracle`] answers [`OracleQuery`]s sent by the guest: raw state during the recording
//! pass, and a proof-carrying [`EthEvmInput`] for exactly the served access set on
//! [`OracleQuery::Finalize`]. zkVM backends embed an [`EthOracle`] into their executor harness
//! (risc0: a `slice_io` handler; Ziren/Airbender: their host extension points), so application
//! host code needs no preflight.

use super::{
    BlockId,
    db::{ProofDb, ProviderDb},
};
use crate::{
    Commitment, CommitmentVersion,
    ethereum::{EthChainSpec, EthEvmInput},
    oracle::{OracleAccountData, OracleBlockId, OracleQuery, OracleResponse},
};
use alloy::{
    network::{BlockResponse, Ethereum},
    providers::Provider,
};
use alloy_primitives::{Address, B256, Sealed, U256};
use anyhow::{Context, Result, anyhow, ensure};
use revm::Database as RevmDatabase;
use std::future::IntoFuture;
use tokio::runtime::Handle;

/// Host oracle answering guest [`OracleQuery`]s against an RPC provider.
///
/// Create one per guest execution; it is stateful (it records the served access set and builds
/// the finalize proofs incrementally).
pub struct EthOracle<P: Provider<Ethereum>> {
    provider: P,
    chain_spec: EthChainSpec,
    handle: Handle,
    /// Commitment block resolution, set on the `Init` query.
    resolved: Option<Resolved<P>>,
    /// Responses queued from the previous finalize so a repeated `Finalize` is idempotent.
    finalized: Option<EthEvmInput>,
}

struct Resolved<P: Provider<Ethereum>> {
    header: alloy::rpc::types::Header,
    db: ProofDb<ProviderDb<Ethereum, P>>,
}
impl<P: Provider<Ethereum> + Clone> EthOracle<P> {
    /// Creates a new oracle for the given provider and chain spec.
    ///
    /// This will panic if called outside the context of a Tokio runtime.
    pub fn new(provider: P, chain_spec: EthChainSpec) -> Self {
        Self {
            provider,
            chain_spec,
            handle: Handle::current(),
            resolved: None,
            finalized: None,
        }
    }

    /// Answers one guest query.
    pub fn handle_query(&mut self, query: OracleQuery) -> Result<OracleResponse> {
        match query {
            OracleQuery::Init { block } => self.handle_init(block),
            OracleQuery::Basic(address) => Ok(OracleResponse::Basic(self.handle_basic(address)?)),
            OracleQuery::Storage { address, index } => Ok(OracleResponse::Storage(
                self.handle_storage(address, index)?,
            )),
            OracleQuery::BlockHash(number) => {
                Ok(OracleResponse::BlockHash(self.handle_block_hash(number)?))
            }
            OracleQuery::Logs(filter) => Ok(OracleResponse::Logs(self.handle_logs(filter)?)),
            OracleQuery::Finalize => Ok(OracleResponse::Finalize(self.handle_finalize()?)),
        }
    }

    fn resolved_mut(&mut self) -> Result<&mut Resolved<P>> {
        self.resolved
            .as_mut()
            .ok_or_else(|| anyhow!("oracle not initialized: the first query must be Init"))
    }

    fn handle_init(&mut self, block: OracleBlockId) -> Result<OracleResponse> {
        ensure!(self.resolved.is_none(), "oracle already initialized");
        let block_id = match block {
            OracleBlockId::Number(n) => BlockId::Number(n.into()),
            OracleBlockId::Latest => BlockId::Number(Default::default()),
            OracleBlockId::Parent => BlockId::Number(super::BlockNumberOrTag::Parent),
            OracleBlockId::Safe => BlockId::Number(super::BlockNumberOrTag::Safe),
            OracleBlockId::Finalized => BlockId::Number(super::BlockNumberOrTag::Finalized),
        };
        let provider = self.provider.clone();
        let rpc_id = tokio::task::block_in_place(|| {
            self.handle
                .block_on(block_id.into_rpc_type::<Ethereum, _>(&provider))
        })?;
        let rpc_block = tokio::task::block_in_place(|| {
            self.handle
                .block_on(provider.get_block(rpc_id).into_future())
        })
        .context("eth_getBlock failed")?
        .with_context(|| format!("block {rpc_id} not found"))?;
        let header = rpc_block.header().clone();

        let provider_db = ProviderDb::new(self.provider.clone(), Default::default(), header.hash);
        let db = ProofDb::new(provider_db);
        let commit = Commitment::new(
            CommitmentVersion::Block as u16,
            header.number,
            header.hash,
            self.chain_spec.digest(),
        );
        let response = OracleResponse::Init {
            header: crate::serde::RlpHeader::new(header.inner.clone()),
            commit: commit.clone(),
        };
        self.resolved = Some(Resolved { header, db });
        Ok(response)
    }

    fn handle_basic(&mut self, address: Address) -> Result<OracleAccountData> {
        let handle = self.handle.clone();
        let resolved = self.resolved_mut()?;
        // fetch the EIP-1186 proof (records the account for the finalize step), then the raw
        // account fields via revm's Database on the same ProofDb
        tokio::task::block_in_place(|| {
            handle.block_on(
                resolved
                    .db
                    .add_access_list(alloy::eips::eip2930::AccessList(vec![
                        alloy::eips::eip2930::AccessListItem {
                            address,
                            storage_keys: vec![],
                        },
                    ])),
            )
        })?;
        let info = resolved.db.basic(address)?;
        let code = match info.as_ref() {
            Some(info) => {
                let code = resolved.db.inner.code_by_hash(info.code_hash)?;
                // record the bytecode in the ProofDb so `from_proof_db` includes it
                resolved.db.code_by_hash(info.code_hash)?;
                code
            }
            None => Default::default(),
        };
        Ok(match info {
            Some(info) => OracleAccountData {
                nonce: info.nonce,
                balance: info.balance,
                code: code.original_bytes(),
            },
            None => OracleAccountData {
                nonce: 0,
                balance: U256::ZERO,
                code: Default::default(),
            },
        })
    }

    fn handle_storage(&mut self, address: Address, index: U256) -> Result<U256> {
        let handle = self.handle.clone();
        let resolved = self.resolved_mut()?;
        // fetch the storage proof (records the key for the finalize step), then the raw value
        tokio::task::block_in_place(|| {
            handle.block_on(
                resolved
                    .db
                    .add_access_list(alloy::eips::eip2930::AccessList(vec![
                        alloy::eips::eip2930::AccessListItem {
                            address,
                            storage_keys: vec![index.into()],
                        },
                    ])),
            )
        })?;
        Ok(resolved.db.storage(address, index)?)
    }

    fn handle_block_hash(&mut self, number: u64) -> Result<B256> {
        Ok(self.resolved_mut()?.db.block_hash(number)?)
    }

    fn handle_logs(
        &mut self,
        filter: alloy_rpc_types::Filter,
    ) -> Result<Vec<alloy_primitives::Log>> {
        let resolved = self
            .resolved
            .as_mut()
            .ok_or_else(|| anyhow!("oracle not initialized: the first query must be Init"))?;
        let block_hash = resolved.db.inner().block();
        let provider = self.provider.clone();
        let handle = self.handle.clone();
        let rpc_logs = tokio::task::block_in_place(|| handle.block_on(provider.get_logs(&filter)))
            .map_err(|err| super::db::Error::Rpc("eth_getLogs", err))?;
        let logs: Vec<_> = rpc_logs.into_iter().map(Into::into).collect();
        // mirror `ProofDb::logs` bookkeeping so `receipt_proof` picks the filter up
        resolved
            .db
            .log_filters
            .push(filter.at_block_hash(block_hash));
        Ok(logs)
    }

    fn handle_finalize(&mut self) -> Result<EthEvmInput> {
        if let Some(input) = &self.finalized {
            return Ok(input.clone());
        }
        let resolved = self
            .resolved
            .take()
            .ok_or_else(|| anyhow!("oracle not initialized: the first query must be Init"))?;
        let header = resolved.header;
        let eth_header = crate::ethereum::EthBlockHeader::try_from(header.clone())
            .map_err(|err| anyhow!("invalid header: {err}"))?;
        let sealed_header = Sealed::new_unchecked(eth_header, header.hash);
        let mut db = resolved.db;
        // the coinbase is always loaded during execution (reward_beneficiary) but may not be
        // touched by the app's calls; record it so its proof is included in the finalize input
        let beneficiary = header.inner.beneficiary;
        if !db.accounts.contains_key(&beneficiary) {
            tokio::task::block_in_place(|| {
                self.handle
                    .block_on(db.add_access_list(alloy::eips::eip2930::AccessList(vec![
                        alloy::eips::eip2930::AccessListItem {
                            address: beneficiary,
                            storage_keys: vec![],
                        },
                    ])))
            })?;
            db.basic(beneficiary)?;
        }
        let handle = self.handle.clone();
        let input = tokio::task::block_in_place(|| {
            handle
                .block_on(async move { crate::BlockInput::from_proof_db(db, sealed_header).await })
        })?;
        let input = EthEvmInput::Block(input);
        self.finalized = Some(input.clone());
        Ok(input)
    }
}
