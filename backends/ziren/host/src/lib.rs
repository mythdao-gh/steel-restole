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

//! Ziren host harness for `steel-core`'s state oracle.
//!
//! [`EthOracleZiren`] provides a Ziren runtime *hook* closure on the state-oracle file descriptor;
//! the guest writes its query to that fd, the hook answers from an RPC provider (via
//! [`steel_core::host::EthOracle`]), and Ziren splices the reply into the guest's input stream.
//!
//! Attach it to an execution with [`EthOracleZiren::install_execute`] (on a `zkm_sdk` `Execute`
//! action) or [`EthOracleZiren::install`] (on a `ZKMContextBuilder`).

use alloy::providers::Provider;
use std::sync::{Arc, Mutex};
use steel_core::{
    ethereum::EthChainSpec,
    host::EthOracle,
    oracle::{OracleCodec, OracleQuery, OracleResponse, PostcardCodec},
};
use zkm_core_executor::{ExecutionError, HookEnv};

/// Ziren host-side oracle, bridging the guest state oracle to an RPC provider.
///
/// The oracle is `Send + Sync` (behind `Arc<Mutex<..>>`) because Ziren requires hook closures to
/// be `Send + Sync`.
pub struct EthOracleZiren<P: Provider<alloy::network::Ethereum> + Clone + Send + Sync + 'static> {
    oracle: Arc<Mutex<EthOracle<P>>>,
}

impl<P: Provider<alloy::network::Ethereum> + Clone + Send + Sync + 'static> EthOracleZiren<P> {
    /// Creates a new oracle for the given provider and chain spec.
    ///
    /// This will panic if called outside the context of a Tokio runtime.
    pub fn new(provider: P, chain_spec: EthChainSpec) -> Self {
        Self {
            oracle: Arc::new(Mutex::new(EthOracle::new(provider, chain_spec))),
        }
    }

    /// Returns the Ziren hook closure answering oracle queries on the state-oracle fd.
    ///
    /// The closure is `Send + Sync + 'static` so it can be handed to either `Execute::with_hook`
    /// or `ZKMContextBuilder::hook`.
    pub fn hook(
        &self,
    ) -> impl FnMut(HookEnv, &[u8]) -> Result<Vec<Vec<u8>>, ExecutionError> + Send + Sync + 'static
    {
        let oracle = Arc::clone(&self.oracle);
        move |_env: HookEnv, from_guest: &[u8]| -> Result<Vec<Vec<u8>>, ExecutionError> {
            let query: OracleQuery = PostcardCodec::decode(from_guest)
                .map_err(|_| ExecutionError::InvalidSyscallUsage(0))?;
            let response: OracleResponse = oracle
                .lock()
                .map_err(|_| ExecutionError::InvalidSyscallUsage(1))?
                .handle_query(query)
                .map_err(|_| ExecutionError::InvalidSyscallUsage(1))?;
            let bytes = PostcardCodec::encode(&response)
                .map_err(|_| ExecutionError::InvalidSyscallUsage(2))?;
            Ok(vec![bytes])
        }
    }

    /// Registers this oracle as a hook on the steel state-oracle file descriptor.
    ///
    /// `builder` is a `zkm_sdk::ZKMContextBuilder` (or anything exposing Ziren's `hook(fd, f)`).
    pub fn install<'a>(
        &self,
        builder: &'a mut zkm_sdk::ZKMContextBuilder<'a>,
    ) -> &'a mut zkm_sdk::ZKMContextBuilder<'a> {
        builder.hook(steel_ziren_core::ORACLE_HOOK_FD, self.hook());
        builder
    }

    /// Attaches this oracle's hook to a `zkm_sdk` `Execute` action.
    pub fn install_execute<'a>(
        &self,
        execute: zkm_sdk::action::Execute<'a>,
    ) -> zkm_sdk::action::Execute<'a> {
        execute.with_hook(steel_ziren_core::ORACLE_HOOK_FD, self.hook())
    }
}
