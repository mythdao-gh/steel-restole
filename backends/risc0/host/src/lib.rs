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

//! risc0 host harness for `steel-core`'s state oracle.
//!
//! [`EthOracleRisc0`] is the `io_callback` handler answering the guest's oracle queries from an
//! RPC provider; install it on the `ExecutorEnv` and the guest can fetch chain state through the
//! VM with no per-app preflight code.
//!
//! Responses larger than one syscall frame (risc0 limits a single `ecall_read` to 1024 bytes)
//! are transferred in chunks; see the wire protocol on [`EthOracleRisc0::install`].

use alloy::providers::Provider;
use anyhow::Result;
use std::{cell::RefCell, rc::Rc};
use steel_core::{
    ethereum::EthChainSpec,
    host::EthOracle,
    oracle::{OracleCodec, OracleQuery, OracleResponse, PostcardCodec},
};

/// Maximum payload bytes per syscall frame (mirrors the guest's limit, ≤ risc0's
/// `MAX_IO_BYTES` of 1024).
const FRAME_SIZE: usize = 1024;

/// risc0 host-side oracle, bridging the guest state oracle to an RPC provider.
///
/// Install with [`EthOracleRisc0::install`]; the guest can then fetch chain state through the VM
/// with no per-app preflight code.
///
/// Wire protocol (mirrors the guest's chunked transport), one state machine per response:
/// - frame 0 (guest sends the encoded request): reply is `n_chunks: u8`.
/// - frame 1 (guest sends empty): reply is the chunk-size list — 2 bytes LE per chunk.
/// - frames 2..: each reply is the next chunk's raw bytes.
pub struct EthOracleRisc0<P: Provider<alloy::network::Ethereum> + Clone + 'static> {
    oracle: Rc<RefCell<EthOracle<P>>>,
    /// Pending transfer for the current response.
    pending: Rc<RefCell<PendingTransfer>>,
}

#[derive(Default)]
struct PendingTransfer {
    /// Chunk sizes (2 bytes LE each), consumed by frame 1.
    sizes: Option<Vec<u8>>,
    /// Remaining chunks, consumed by frames 2.. in order.
    chunks: Vec<Vec<u8>>,
}

impl<P: Provider<alloy::network::Ethereum> + Clone + 'static> EthOracleRisc0<P> {
    /// Creates a new oracle for the given provider and chain spec.
    ///
    /// This will panic if called outside the context of a Tokio runtime.
    pub fn new(provider: P, chain_spec: EthChainSpec) -> Self {
        Self {
            oracle: Rc::new(RefCell::new(EthOracle::new(provider, chain_spec))),
            pending: Rc::new(RefCell::new(PendingTransfer::default())),
        }
    }

    /// Installs this oracle as the `io_callback` handler on the executor environment builder.
    pub fn install(self, builder: &mut risc0_zkvm::ExecutorEnvBuilder<'_>) -> Result<()> {
        let oracle = Rc::clone(&self.oracle);
        let pending = Rc::clone(&self.pending);
        builder.io_callback(
            steel_risc0_core::ORACLE_SYSCALL_NAME,
            move |from_guest: risc0_zkvm::Bytes| {
                if !from_guest.is_empty() {
                    // frame 0: the request. Compute the full response and split it into chunks.
                    let query: OracleQuery =
                        PostcardCodec::decode(&from_guest).map_err(|err| anyhow::anyhow!(err))?;
                    let response: OracleResponse = oracle.borrow_mut().handle_query(query)?;
                    let bytes =
                        PostcardCodec::encode(&response).map_err(|err| anyhow::anyhow!(err))?;
                    let chunks: Vec<Vec<u8>> =
                        bytes.chunks(FRAME_SIZE).map(<[u8]>::to_vec).collect();
                    let sizes: Vec<u8> = chunks
                        .iter()
                        .flat_map(|c| (c.len() as u16).to_le_bytes())
                        .collect();
                    let n = chunks.len() as u8;
                    *pending.borrow_mut() = PendingTransfer {
                        sizes: Some(sizes),
                        chunks,
                    };
                    return Ok(vec![n].into());
                }
                // subsequent frames: size list first, then the chunks in order
                let mut pending = pending.borrow_mut();
                if let Some(sizes) = pending.sizes.take() {
                    return Ok(sizes.into());
                }
                let next = pending.chunks.first().cloned().unwrap_or_default();
                if !next.is_empty() {
                    pending.chunks.remove(0);
                }
                Ok(next.into())
            },
        );
        Ok(())
    }
}
