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

//! SP1 host harness for `steel-core`'s state oracle.
//!
//! Because SP1's guest input is a **pre-filled** buffer (see `steel-sp1-core`), the host must
//! produce the oracle's responses before the guest runs. [`RecordingTransport`] is a native
//! [`steel_core::oracle::OracleTransport`] backed by an in-process
//! [`steel_core::host::EthOracle`]: run the app's code once against it (the *same* code the guest
//! runs), collect every encoded [`OracleResponse`] in query order, then write them into
//! `SP1Stdin` ahead of the app's own input.
//!
//! ```ignore
//! // host
//! let (recorder, shared) = steel_sp1_host::RecordingTransport::shared(provider, chain_spec);
//! let env = EthOracleEnv::init(chain_spec, block, recorder)?;
//! let app_result = steel_callproof::call_proof_request(&mut env, &request)?;
//! let responses = shared.take();            // the ordered encoded OracleResponses
//! let mut stdin = SP1Stdin::new();
//! stdin.write(&(responses.len() as u32));
//! for r in &responses { stdin.write_vec(r.clone()); }
//! stdin.write(&request);
//! ```
//!
//! The recorded responses are byte-identical to what the risc0/Ziren/Airbender hosts serve: all
//! four backends call the same [`EthOracle::handle_query`].

use alloy::providers::Provider;
use std::sync::{Arc, Mutex};
use steel_core::{
    OracleError,
    ethereum::EthChainSpec,
    host::EthOracle,
    oracle::{CborCodec, OracleCodec, OracleQuery, OracleResponse, OracleTransport},
};

/// A handle to a recorder's response list, readable after the transport is moved into an oracle
/// env.
#[derive(Clone, Debug, Default)]
pub struct ResponseHandle {
    responses: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ResponseHandle {
    /// The encoded responses recorded so far, in query order (a clone).
    pub fn responses(&self) -> Vec<Vec<u8>> {
        self.responses.lock().expect("response lock").clone()
    }

    /// Take the recorded responses out, leaving the list empty.
    pub fn take(&self) -> Vec<Vec<u8>> {
        core::mem::take(&mut *self.responses.lock().expect("response lock"))
    }

    /// How many responses have been recorded.
    pub fn len(&self) -> usize {
        self.responses.lock().expect("response lock").len()
    }

    /// Whether nothing has been recorded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A native [`OracleTransport`] that answers queries with an in-process [`EthOracle`] and records
/// every encoded response, in order.
pub struct RecordingTransport<P: Provider<alloy::network::Ethereum>> {
    oracle: EthOracle<P>,
    shared: ResponseHandle,
}

impl<P: Provider<alloy::network::Ethereum> + Clone> RecordingTransport<P> {
    /// Build a recorder over the RPC provider and chain spec.
    ///
    /// Panics if called outside a Tokio runtime (the underlying oracle needs one).
    pub fn new(provider: P, chain_spec: EthChainSpec) -> Self {
        Self::shared(provider, chain_spec).0
    }

    /// Build a recorder together with a [`ResponseHandle`] that survives the transport being
    /// moved into an [`steel_core::oracle::EthOracleEnv`].
    pub fn shared(provider: P, chain_spec: EthChainSpec) -> (Self, ResponseHandle) {
        let shared = ResponseHandle::default();
        let transport = Self {
            oracle: EthOracle::new(provider, chain_spec),
            shared: shared.clone(),
        };
        (transport, shared)
    }

    /// How many responses have been recorded.
    pub fn count(&self) -> usize {
        self.shared.len()
    }
}

impl<P: Provider<alloy::network::Ethereum> + Clone> OracleTransport for RecordingTransport<P> {
    fn roundtrip(&mut self, request: &[u8]) -> Result<Vec<u8>, OracleError> {
        let query: OracleQuery = CborCodec::decode(request)?;
        let response: OracleResponse = self
            .oracle
            .handle_query(query)
            .map_err(|e| OracleError::Transport(e.to_string()))?;
        let bytes = CborCodec::encode(&response)?;
        self.shared
            .responses
            .lock()
            .expect("response lock")
            .push(bytes.clone());
        Ok(bytes)
    }
}
