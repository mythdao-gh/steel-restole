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

//! Airbender host harness for `steel-core`'s state oracle.
//!
//! Airbender's non-determinism CSR speaks the memory-based query protocol
//! (`riscv_transpiler::oracle`): the guest writes a query ID and one input word, then reads the
//! response words. [`EthOracleProcessor`] registers as the processor for
//! [`STEEL_STATE_QUERY_ID`]: the input word is the guest address of the framed request, which it
//! reads through `QuerierMemory`, decodes with `steel-core`'s oracle codec, answers from RPC via
//! [`EthOracle`], and appends the framed response words.
//!
//! Wire format of the payload on this channel (mirrors `steel-airbender-core`):
//! a request/response is written as a length word (bytes) followed by the payload in
//! little-endian `u32` words, zero-padded to a word boundary.

use alloy::providers::Provider;
use riscv_transpiler::oracle::{
    OracleQueryProcessor, QuerierMemory, RunMode, read_querier_u32_words_into,
    respond_to_every_target,
};
use steel_core::{
    ethereum::EthChainSpec,
    host::EthOracle,
    oracle::{OracleCodec, OracleQuery, OracleResponse, PostcardCodec},
};

/// Query ID of the steel state oracle (must match `steel_airbender_core::STEEL_STATE_QUERY_ID`).
pub const STEEL_STATE_QUERY_ID: u32 = 0x5354_4545; // "STEE"

/// Airbender oracle processor bridging the guest state oracle to an RPC provider.
pub struct EthOracleProcessor<P: Provider<alloy::network::Ethereum> + Clone> {
    oracle: EthOracle<P>,
}

impl<P: Provider<alloy::network::Ethereum> + Clone> EthOracleProcessor<P> {
    /// Creates a processor for the given provider and chain spec.
    ///
    /// This will panic if called outside the context of a Tokio runtime.
    pub fn new(provider: P, chain_spec: EthChainSpec) -> Self {
        Self {
            oracle: EthOracle::new(provider, chain_spec),
        }
    }
}

impl<P: Provider<alloy::network::Ethereum> + Clone> OracleQueryProcessor for EthOracleProcessor<P> {
    fn supported_memory_query_ids(&self) -> Vec<u32> {
        vec![STEEL_STATE_QUERY_ID]
    }

    fn process_memory_query(
        &mut self,
        query_id: u32,
        input_word: usize,
        memory: &dyn QuerierMemory,
        mode: RunMode,
        native_run_responses: &mut Vec<u32>,
        guest_run_responses: &mut Vec<u32>,
    ) {
        assert_eq!(query_id, STEEL_STATE_QUERY_ID, "unexpected query id");
        // the input word is the guest address of the framed request
        let request = read_framed(memory, input_word as u32)
            .expect("guest state-oracle request must be framed in memory");
        let query: OracleQuery = PostcardCodec::decode(&request)
            .expect("guest state-oracle request must decode as an OracleQuery");
        let response: OracleResponse = self
            .oracle
            .handle_query(query)
            .expect("state oracle failed to answer the query");
        let bytes = PostcardCodec::encode(&response).expect("oracle response must encode");
        respond_to_every_target(
            mode,
            frame_words(&bytes),
            native_run_responses,
            guest_run_responses,
        );
    }
}

/// Reads a framed payload (`len` word plus payload words) from guest memory at `address`.
fn read_framed(memory: &dyn QuerierMemory, address: u32) -> Result<Vec<u8>, &'static str> {
    let len = memory
        .read_u32(address as usize)
        .map_err(|_| "unreadable frame length")? as usize;
    let mut words = vec![0u32; len.div_ceil(4)];
    // the payload starts one word after the length word
    read_querier_u32_words_into(memory, address as usize + 4, &mut words)
        .map_err(|_| "unreadable frame payload")?;
    let mut bytes = Vec::with_capacity(len);
    for word in words {
        for byte in word.to_le_bytes() {
            if bytes.len() == len {
                return Ok(bytes);
            }
            bytes.push(byte);
        }
    }
    Ok(bytes)
}

/// Encodes `bytes` as a length word plus padded little-endian `u32` words.
fn frame_words(bytes: &[u8]) -> Vec<u32> {
    let mut words = Vec::with_capacity(1 + bytes.len().div_ceil(4));
    words.push(bytes.len() as u32);
    for chunk in bytes.chunks(4) {
        let mut padded = [0u8; 4];
        padded[..chunk.len()].copy_from_slice(chunk);
        words.push(u32::from_le_bytes(padded));
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Host model of the guest framing: what `steel-airbender-core` writes.
    #[test]
    fn frame_matches_guest_side() {
        let bytes = b"steel-oracle-request";
        let words = frame_words(bytes);
        assert_eq!(words[0], bytes.len() as u32);
        let mut rebuilt = Vec::new();
        for word in &words[1..] {
            rebuilt.extend_from_slice(&word.to_le_bytes());
        }
        rebuilt.truncate(bytes.len());
        assert_eq!(rebuilt, bytes);
    }
}
