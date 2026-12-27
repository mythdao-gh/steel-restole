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

//! Type aliases and specifications for Ethereum.
use crate::{
    CallError, EvmBlockHeader, EvmEnv, EvmFactory, EvmInput, EvmSpecId,
    config::{ChainSpec, ForkCondition},
    serde::{Eip2718Wrapper, RlpHeader},
};
use alloc::collections::BTreeMap;
use alloy_consensus::{Eip658Value, TxReceipt};
use alloy_eips::{Encodable2718, Typed2718, eip4844, eip7691};
use alloy_evm::{Database, EthEvmFactory as AlloyEthEvmFactory, EvmFactory as AlloyEvmFactory};
use alloy_primitives::{Address, B256, BlockNumber, Bloom, Bytes, TxKind, U256};
use core::error::Error as StdError;
use delegate::delegate;
use revm::{
    context::{BlockEnv, CfgEnv, TxEnv},
    context_interface::block::BlobExcessGasAndPrice,
    inspector::NoOpInspector,
    primitives::hardfork::SpecId,
};
use serde::{Deserialize, Serialize};
/// A minimal `Lazy` for `no_std` + `std`: backed by `once_cell::race::OnceBox`.
///
/// `once_cell::sync::Lazy` needs `std`; `race::OnceBox` works everywhere `alloc` does.
pub struct Lazy<T> {
    cell: once_cell::race::OnceBox<T>,
    init: fn() -> T,
}

impl<T> Lazy<T> {
    /// Creates a new lazily-initialized static with the given initializer.
    pub const fn new(init: fn() -> T) -> Self {
        Self {
            cell: once_cell::race::OnceBox::new(),
            init,
        }
    }
}

impl<T> core::ops::Deref for Lazy<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.cell
            .get_or_init(|| alloc::boxed::Box::new((self.init)()))
    }
}

/// [ChainSpec] for Ethereum.
pub type EthChainSpec = ChainSpec<SpecId>;

/// [CallError] for Ethereum.
pub type EthCallError = CallError<<EthEvmFactory as EvmFactory>::HaltReason>;

/// [EvmEnv] for Ethereum.
pub type EthEvmEnv<D, C> = EvmEnv<D, EthEvmFactory, C>;

/// [EvmInput] for Ethereum.
pub type EthEvmInput = EvmInput<EthEvmFactory>;

/// [EvmBlockHeader] for Ethereum.
pub type EthBlockHeader = RlpHeader<alloy_consensus::Header>;

macro_rules! define_chain_specs {
    ($($(#[$meta:meta])* $name:ident { chain_id: $id:literal, forks: $forks:expr $(,)? })*) => {
        $(
            $(#[$meta])*
            pub static $name: Lazy<EthChainSpec> = Lazy::new(|| EthChainSpec {
                chain_id: $id,
                forks: BTreeMap::from($forks),
            });
        )*

        impl EthChainSpec {
            /// Resolves a chain ID to a known [ChainSpec] reference.
            #[must_use]
            pub fn from_chain_id(chain_id: u64) -> Option<&'static Self> {
                match chain_id {
                    $($id => Some(&$name),)*
                    _ => None,
                }
            }
        }
    };
}

define_chain_specs! {
    /// The Ethereum Mainnet [ChainSpec].
    ETH_MAINNET_CHAIN_SPEC {
        chain_id: 1,
        forks: [
            (SpecId::MERGE, ForkCondition::Block(15_537_394)),
            (SpecId::SHANGHAI, ForkCondition::Timestamp(1_681_338_455)),
            (SpecId::CANCUN, ForkCondition::Timestamp(1_710_338_135)),
            (SpecId::PRAGUE, ForkCondition::Timestamp(1_746_612_311)),
            (SpecId::OSAKA, ForkCondition::Timestamp(1_764_798_551)),
        ],
    }
    /// The Ethereum Sepolia [ChainSpec].
    ETH_SEPOLIA_CHAIN_SPEC {
        chain_id: 11155111,
        forks: [
            (SpecId::MERGE, ForkCondition::Block(1_735_371)),
            (SpecId::SHANGHAI, ForkCondition::Timestamp(1_677_557_088)),
            (SpecId::CANCUN, ForkCondition::Timestamp(1_706_655_072)),
            (SpecId::PRAGUE, ForkCondition::Timestamp(1_741_159_776)),
            (SpecId::OSAKA, ForkCondition::Timestamp(1_760_427_360)),
        ],
    }
    /// The Ethereum Hoodi [ChainSpec].
    ETH_HOODI_CHAIN_SPEC {
        chain_id: 560048,
        forks: [
            (SpecId::CANCUN, ForkCondition::Block(0)),
            (SpecId::PRAGUE, ForkCondition::Timestamp(1_742_999_832)),
            (SpecId::OSAKA, ForkCondition::Timestamp(1_761_677_592)),
        ],
    }
    /// [ChainSpec] for a custom Steel Testnet using the Prague EVM.
    STEEL_TEST_PRAGUE_CHAIN_SPEC {
        chain_id: 5733100018,
        forks: [(SpecId::PRAGUE, ForkCondition::Block(0))],
    }
    /// [ChainSpec] for a custom Steel Testnet using the Osaka EVM.
    STEEL_TEST_OSAKA_CHAIN_SPEC {
        chain_id: 5733100019,
        forks: [(SpecId::OSAKA, ForkCondition::Block(0))],
    }
    /// The Base Mainnet [ChainSpec] (OP-stack).
    ///
    /// Base is an Optimism-stack chain: its fork ladder is OP's (Bedrock … Jovian, then
    /// "Azul" = the Karst-equivalent Osaka-EVM fork). The vendored `steel-core` only carries
    /// the Ethereum [`SpecId`] ladder, so this spec is upstream `risc0-op-steel`'s OP ladder
    /// **projected onto Ethereum `SpecId`s** via `OpSpecId::into_eth_spec()` at the same
    /// timestamps:
    ///
    /// | Base fork | timestamp | Ethereum spec |
    /// | --- | --- | --- |
    /// | Bedrock (genesis) | block 0 | Merge |
    /// | Canyon | 1_704_992_401 | Shanghai |
    /// | Ecotone | 1_710_374_401 | Cancun (EIP-4844, EIP-4788) |
    /// | Isthmus | 1_746_806_401 | Prague (EIP-2935) |
    /// | Azul | 1_779_386_400 | Osaka |
    ///
    /// The EIP flags agree with upstream's `OpSpecId`: `has_eip4788` from Ecotone and
    /// `has_eip2935` from Isthmus.
    ///
    /// **Caveats (OP-stack differences this projection does not model):**
    /// - The `configID` (chain-spec digest) is *this* spec's digest and therefore differs from
    ///   upstream `risc0-op-steel`'s `BASE_MAINNET_CHAIN_SPEC.digest()`; on-chain verification
    ///   must use the value pinned by this crate's tests (see `contracts/src/Steel.sol`).
    /// - OP's precompile set is not Ethereum's: Base has RIP-7212 `P256VERIFY` (0x100) from
    ///   Fjord (inside the Cancun window), whereas the Ethereum ladder only enables it at
    ///   Osaka. A view call that touches 0x100 before Azul would diverge.
    /// - OP-only transaction semantics (deposit txs, L1 data fee) are irrelevant to the
    ///   `eth_call`-style view calls Steel executes.
    ///
    /// Full OP-stack support is a follow-up: vendor upstream `risc0-op-steel`
    /// (`OpSpecId`/`OpEvmFactory`/`OpBlockHeader`/`OpEvmInput`) and make the state oracle
    /// generic over the [`EvmFactory`].
    BASE_MAINNET_CHAIN_SPEC {
        chain_id: 8453,
        forks: [
            // Bedrock (launch)
            (SpecId::MERGE, ForkCondition::Block(0)),
            // Canyon -> Shanghai
            (SpecId::SHANGHAI, ForkCondition::Timestamp(1_704_992_401)),
            // Ecotone -> Cancun (EIP-4844 + EIP-4788)
            (SpecId::CANCUN, ForkCondition::Timestamp(1_710_374_401)),
            // Isthmus -> Prague (EIP-2935)
            (SpecId::PRAGUE, ForkCondition::Timestamp(1_746_806_401)),
            // Azul -> Osaka (Base's Karst-equivalent fork)
            (SpecId::OSAKA, ForkCondition::Timestamp(1_779_386_400)),
        ],
    }
    /// The Base Sepolia [ChainSpec] (OP-stack; see [`BASE_MAINNET_CHAIN_SPEC`]).
    ///
    /// Same projection as Base Mainnet, at Base Sepolia's OP-fork timestamps:
    /// Ecotone 1_708_534_800 → Cancun, Isthmus 1_744_905_600 → Prague,
    /// Azul 1_776_708_000 → Osaka.
    BASE_SEPOLIA_CHAIN_SPEC {
        chain_id: 84532,
        forks: [
            // Bedrock (launch)
            (SpecId::MERGE, ForkCondition::Block(0)),
            // Canyon -> Shanghai
            (SpecId::SHANGHAI, ForkCondition::Timestamp(1_699_981_200)),
            // Ecotone -> Cancun
            (SpecId::CANCUN, ForkCondition::Timestamp(1_708_534_800)),
            // Isthmus -> Prague
            (SpecId::PRAGUE, ForkCondition::Timestamp(1_744_905_600)),
            // Azul -> Osaka
            (SpecId::OSAKA, ForkCondition::Timestamp(1_776_708_000)),
        ],
    }
}

/// [EvmFactory] for Ethereum.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EthEvmFactory;

impl EvmFactory for EthEvmFactory {
    type Evm<DB: Database> = <AlloyEthEvmFactory as AlloyEvmFactory>::Evm<DB, NoOpInspector>;
    type Tx = <AlloyEthEvmFactory as AlloyEvmFactory>::Tx;
    type Error<DBError: StdError + Send + Sync + 'static> =
        <AlloyEthEvmFactory as AlloyEvmFactory>::Error<DBError>;
    type HaltReason = <AlloyEthEvmFactory as AlloyEvmFactory>::HaltReason;
    type Spec = <AlloyEthEvmFactory as AlloyEvmFactory>::Spec;
    type SpecId = SpecId;
    type Header = EthBlockHeader;
    type Receipt = EthReceipt;

    fn new_tx(address: Address, data: Bytes) -> Self::Tx {
        TxEnv {
            caller: address,
            kind: TxKind::Call(address),
            data,
            chain_id: None,
            ..Default::default()
        }
    }

    fn create_evm<DB: Database>(
        db: DB,
        chain_id: u64,
        spec_id: SpecId,
        header: &Self::Header,
    ) -> Self::Evm<DB> {
        let mut cfg_env = CfgEnv::new_with_spec(spec_id).with_chain_id(chain_id);
        cfg_env.disable_nonce_check = true;
        cfg_env.disable_balance_check = true;
        cfg_env.disable_block_gas_limit = true;
        // `eth_call` semantics: the transaction is not a real Ethereum transaction, so the
        // Osaka EIP-7825 per-transaction gas cap (16,777,216) does not apply. A view call in a
        // Steel guest may intentionally be given far more gas than a real transaction could
        // carry (e.g. a batch that verifies expensive signatures or nested proofs).
        cfg_env.tx_gas_limit_cap = Some(u64::MAX);
        // Disabled because eth_call is sometimes used with eoa senders
        cfg_env.disable_eip3607 = true;
        // The basefee should be ignored for eth_call
        cfg_env.disable_base_fee = true;

        let block_env = header.to_block_env(spec_id);

        AlloyEthEvmFactory::default().create_evm(db, (cfg_env, block_env).into())
    }
}

impl EvmSpecId for SpecId {
    #[inline]
    fn has_eip4788(&self) -> bool {
        self >= &SpecId::CANCUN
    }
    #[inline]
    fn has_eip2935(&self) -> bool {
        self >= &SpecId::PRAGUE
    }
    #[inline]
    fn to_u32(&self) -> u32 {
        *self as u32
    }
}

impl EvmBlockHeader for EthBlockHeader {
    type SpecId = SpecId;

    #[inline]
    fn parent_hash(&self) -> &B256 {
        &self.inner().parent_hash
    }
    #[inline]
    fn number(&self) -> BlockNumber {
        self.inner().number
    }
    #[inline]
    fn timestamp(&self) -> u64 {
        self.inner().timestamp
    }
    #[inline]
    fn state_root(&self) -> &B256 {
        &self.inner().state_root
    }
    #[inline]
    fn receipts_root(&self) -> &B256 {
        &self.inner().receipts_root
    }
    #[inline]
    fn logs_bloom(&self) -> &Bloom {
        &self.inner().logs_bloom
    }

    #[inline]
    fn to_block_env(&self, spec: Self::SpecId) -> BlockEnv {
        let header = self.inner();

        let blob_excess_gas_and_price = header.excess_blob_gas.map(|excess_blob_gas| match spec {
            SpecId::CANCUN => BlobExcessGasAndPrice::new(
                excess_blob_gas,
                eip4844::BLOB_GASPRICE_UPDATE_FRACTION as u64,
            ),
            SpecId::PRAGUE => BlobExcessGasAndPrice::new(
                excess_blob_gas,
                eip7691::BLOB_GASPRICE_UPDATE_FRACTION_PECTRA as u64,
            ),
            SpecId::OSAKA => BlobExcessGasAndPrice::new(
                excess_blob_gas,
                eip7691::BLOB_GASPRICE_UPDATE_FRACTION_PECTRA as u64,
            ),
            _ => unimplemented!("unsupported spec with `excess_blob_gas`: {spec}"),
        });

        BlockEnv {
            number: U256::from(header.number),
            beneficiary: header.beneficiary,
            timestamp: U256::from(header.timestamp),
            gas_limit: header.gas_limit,
            basefee: header.base_fee_per_gas.unwrap_or_default(),
            difficulty: header.difficulty,
            prevrandao: (spec >= SpecId::MERGE).then_some(header.mix_hash),
            blob_excess_gas_and_price,
            slot_num: header.slot_number.unwrap_or_default(),
        }
    }
}

/// [EvmFactory::Receipt] for Ethereum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EthReceipt(Eip2718Wrapper<alloy_consensus::ReceiptEnvelope>);

impl Typed2718 for EthReceipt {
    delegate! {
        to self.0 { fn ty(&self) -> u8; }
    }
}

impl Encodable2718 for EthReceipt {
    delegate! {
        to self.0 {
            fn encode_2718_len(&self) -> usize;
            fn encode_2718(&self, out: &mut dyn alloy_rlp::BufMut);
        }
    }
}

impl TxReceipt for EthReceipt {
    type Log = <alloy_consensus::ReceiptEnvelope as TxReceipt>::Log;

    delegate! {
        to self.0 {
            fn status_or_post_state(&self) -> Eip658Value;
            fn status(&self) -> bool;
            fn bloom(&self) -> Bloom;
            fn cumulative_gas_used(&self) -> u64;
            fn logs(&self) -> &[Self::Log];
        }
    }
}

#[cfg(feature = "host")]
impl From<alloy_rpc_types::TransactionReceipt> for EthReceipt {
    #[inline]
    fn from(rpc_receipt: alloy_rpc_types::TransactionReceipt) -> Self {
        // Unfortunately ReceiptResponse does not implement ReceiptEnvelope, so we have to
        // manually convert it.
        // TODO(https://github.com/alloy-rs/alloy/issues/854): use ReceiptEnvelope directly
        Self(Eip2718Wrapper::new(
            rpc_receipt.into_inner().into_primitives_receipt(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_chain_id() {
        assert!(EthChainSpec::from_chain_id(0).is_none());
        assert_eq!(
            EthChainSpec::from_chain_id(1),
            Some(&*ETH_MAINNET_CHAIN_SPEC)
        );
    }

    mod spec_digest {
        use super::*;
        use alloy::primitives::b256;

        // NOTE: If these are updated here, make sure to update them in Steel.sol

        #[test]
        fn mainnet() {
            assert_eq!(
                ETH_MAINNET_CHAIN_SPEC.digest(),
                b256!("0x47dc59f84afd2e9e7a48c4012004ab7c77fbd9acf822bf1143b8442c6c8851d4")
            );
        }

        #[test]
        fn sepolia() {
            assert_eq!(
                ETH_SEPOLIA_CHAIN_SPEC.digest(),
                b256!("0x90c1e882b1f0fda4dc7f1c66c07ed3d2a74e443834905faa9f32f583b71f459d")
            );
        }

        #[test]
        fn hoodi() {
            assert_eq!(
                ETH_HOODI_CHAIN_SPEC.digest(),
                b256!("0x34cb1defd939572b00439d2c13f93c033b82227067371c910ad104d527c78860")
            );
        }

        #[test]
        fn testnet_prague() {
            assert_eq!(
                STEEL_TEST_PRAGUE_CHAIN_SPEC.digest(),
                b256!("0x33e32d9590cd4b168773ca27de65d535f2e744274b1437acb712dd4264f2eb87")
            );
        }

        #[test]
        fn testnet_osaka() {
            assert_eq!(
                STEEL_TEST_OSAKA_CHAIN_SPEC.digest(),
                b256!("0x2a80c688d324f578513161dda9e9a5773c0ee052f50304a94339e966da28b2ad")
            );
        }

        // Base is an OP-stack chain projected onto the Ethereum spec ladder (see
        // BASE_MAINNET_CHAIN_SPEC). These digests are what on-chain verification pins.
        #[test]
        fn base_mainnet() {
            assert_eq!(
                BASE_MAINNET_CHAIN_SPEC.digest(),
                b256!("0xacdf350bc334c2f181935d5561c237f00848417fc173cd0cc51a3457b9ce0408")
            );
        }

        #[test]
        fn base_sepolia() {
            assert_eq!(
                BASE_SEPOLIA_CHAIN_SPEC.digest(),
                b256!("0x202282dfd194679c471f446981a01db38ef93a967c19cfc1596f92a45ac1de69")
            );
        }

        /// The same chains modelled upstream in `risc0-op-steel`, where the ladder is keyed by
        /// `OpSpecId` (discriminants 100..=109) instead of Ethereum [`SpecId`]. Those specs
        /// therefore digest *differently* to the projected ones above — this is the no-mixing
        /// rule, and it is pinned so a regression in either direction is caught.
        ///
        /// Values recomputed independently from the tagged-struct scheme
        /// (`ChainSpec(chain_id,forks)` over `H(spec_u32 || "Timestamp"/"Block" || value)`)
        /// over the OP ladder, and they match upstream `risc0-op-steel`'s own test constants.
        const UPSTREAM_OP_BASE_MAINNET_DIGEST: B256 =
            b256!("0xd16332d74ced8e4fa1cc0810be6d01ea607018745cba80c230a4b79498c513ef");
        const UPSTREAM_OP_BASE_SEPOLIA_DIGEST: B256 =
            b256!("0x3519660d6ecbd34367740f5ca18449cba8b389594f69f177bbf21c46e505c61e");

        #[test]
        fn base_projected_digests_differ_from_upstream_op_specs() {
            // our projected Base specs must NOT carry the upstream OP-steel digest
            assert_ne!(
                BASE_MAINNET_CHAIN_SPEC.digest(),
                UPSTREAM_OP_BASE_MAINNET_DIGEST
            );
            assert_ne!(
                BASE_SEPOLIA_CHAIN_SPEC.digest(),
                UPSTREAM_OP_BASE_SEPOLIA_DIGEST
            );
            // and the two upstream-shaped constants are distinct from each other, and non-zero
            assert_ne!(
                UPSTREAM_OP_BASE_MAINNET_DIGEST,
                UPSTREAM_OP_BASE_SEPOLIA_DIGEST
            );
            assert_ne!(UPSTREAM_OP_BASE_MAINNET_DIGEST, B256::ZERO);

            // a consumer must pin exactly one set: refuse the other shape outright
            let pinned = BASE_MAINNET_CHAIN_SPEC.digest();
            assert!(pinned != UPSTREAM_OP_BASE_MAINNET_DIGEST);
        }

        /// Reproduces the upstream OP-ladder digest from scratch, so the constants above are
        /// not taken on trust from a comment.
        #[test]
        fn upstream_op_digest_is_reproducible() {
            use sha2::{Digest, Sha256};

            // op-revm OpSpecId discriminants
            const BEDROCK: u32 = 100;
            const REGOLITH: u32 = 101;
            const CANYON: u32 = 102;
            const ECOTONE: u32 = 103;
            const FJORD: u32 = 104;
            const GRANITE: u32 = 105;
            const HOLOCENE: u32 = 106;
            const ISTHMUS: u32 = 107;
            const JOVIAN: u32 = 108;
            const KARST: u32 = 109;

            fn fork(spec: u32, cond: ForkCondition) -> [u8; 32] {
                let mut h = Sha256::new();
                h.update(spec.to_le_bytes());
                match cond {
                    ForkCondition::Block(n) => {
                        h.update(b"Block");
                        h.update(n.to_le_bytes());
                    }
                    ForkCondition::Timestamp(ts) => {
                        h.update(b"Timestamp");
                        h.update(ts.to_le_bytes());
                    }
                }
                h.finalize().into()
            }

            fn chain(chain_id: u64, forks: &[(u32, ForkCondition)]) -> B256 {
                let tag = Sha256::digest(b"ChainSpec(chain_id,forks)");
                let mut h = Sha256::new();
                h.update(tag);
                for (spec, cond) in forks {
                    h.update(fork(*spec, cond.clone()));
                }
                h.update(chain_id.to_le_bytes());
                h.update(u16::try_from(forks.len()).unwrap().to_le_bytes());
                B256::from(<[u8; 32]>::from(h.finalize()))
            }

            use ForkCondition::{Block, Timestamp};
            let mainnet = [
                (BEDROCK, Block(0)),
                (REGOLITH, Timestamp(0)),
                (CANYON, Timestamp(1_704_992_401)),
                (ECOTONE, Timestamp(1_710_374_401)),
                (FJORD, Timestamp(1_720_627_201)),
                (GRANITE, Timestamp(1_726_070_401)),
                (HOLOCENE, Timestamp(1_736_445_601)),
                (ISTHMUS, Timestamp(1_746_806_401)),
                (JOVIAN, Timestamp(1_764_691_201)),
                (KARST, Timestamp(1_779_386_400)),
            ];
            let sepolia = [
                (BEDROCK, Block(0)),
                (REGOLITH, Timestamp(0)),
                (CANYON, Timestamp(1_699_981_200)),
                (ECOTONE, Timestamp(1_708_534_800)),
                (FJORD, Timestamp(1_716_998_400)),
                (GRANITE, Timestamp(1_723_478_400)),
                (HOLOCENE, Timestamp(1_732_633_200)),
                (ISTHMUS, Timestamp(1_744_905_600)),
                (JOVIAN, Timestamp(1_763_568_001)),
                (KARST, Timestamp(1_776_708_000)),
            ];
            assert_eq!(
                chain(8453, &mainnet),
                UPSTREAM_OP_BASE_MAINNET_DIGEST,
                "upstream OP-stack Base mainnet digest"
            );
            assert_eq!(
                chain(84532, &sepolia),
                UPSTREAM_OP_BASE_SEPOLIA_DIGEST,
                "upstream OP-stack Base Sepolia digest"
            );
        }
    }

    #[test]
    fn from_chain_id_base() {
        assert_eq!(
            EthChainSpec::from_chain_id(8453),
            Some(&*BASE_MAINNET_CHAIN_SPEC)
        );
        assert_eq!(
            EthChainSpec::from_chain_id(84532),
            Some(&*BASE_SEPOLIA_CHAIN_SPEC)
        );
        // Base fork projection: Cancun at Ecotone, Prague at Isthmus, Osaka at Azul
        let spec = &*BASE_MAINNET_CHAIN_SPEC;
        assert_eq!(
            *spec.active_fork(1, 1_710_374_400).unwrap(),
            SpecId::SHANGHAI
        );
        assert_eq!(*spec.active_fork(1, 1_710_374_401).unwrap(), SpecId::CANCUN);
        assert_eq!(*spec.active_fork(1, 1_746_806_400).unwrap(), SpecId::CANCUN);
        assert_eq!(*spec.active_fork(1, 1_746_806_401).unwrap(), SpecId::PRAGUE);
        assert_eq!(*spec.active_fork(1, 1_779_386_399).unwrap(), SpecId::PRAGUE);
        assert_eq!(*spec.active_fork(1, 1_779_386_400).unwrap(), SpecId::OSAKA);
    }
}
