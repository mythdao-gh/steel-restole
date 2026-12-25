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

//! Demo app logic shared across zkVM guest backends.
//!
//! The guest program calls `Value::val()` on a minimal hand-assembled contract (SLOAD of slot 0,
//! initialized to 42 at deployment), once against the recording oracle environment and once
//! against the validated environment; the backend then commits the 96-byte commitment journal.

use alloy_primitives::{Address, U256, hex};
use steel_core::{SteelGuestEnv, ethereum::EthCallError};

/// The value stored in slot 0 by the constructor.
pub const DEMO_VALUE: u64 = 42;

/// Init bytecode of the demo `Value` contract (hand-assembled, FRONTIER-safe opcodes only).
///
/// Constructor: `sstore(0, 42)`, then CODECOPY the 10-byte runtime to memory and RETURN it.
/// Runtime: `return(sload(0))` — answers any call with the 32-byte value of storage slot 0.
pub const DEMO_CONTRACT_INIT: &[u8] =
    &hex!("602a600055600b6011600039600b6000f360005460005260206000f3");

alloy_sol_types::sol! {
    /// Minimal demo contract: returns `sload(0)`.
    #[derive(Debug, PartialEq, Eq)]
    contract Value {
        function val() external view returns (uint256);
    }
}

/// Runs the demo app against any guest environment and returns the `val()` result.
///
/// This function is executed twice per guest run: once on the recording oracle environment and
/// once on the validated environment; both runs must return identical values.
pub fn app<E: SteelGuestEnv>(env: &mut E, contract: Address) -> Result<U256, EthCallError> {
    env.call(contract, &Value::valCall {})
}

// --- conformance app -------------------------------------------------------

/// Sepolia USDT contract whose `balanceOf(0)` the checked-in conformance fixtures preflighted.
pub const SEPOLIA_USDT: alloy_primitives::Address =
    alloy_primitives::address!("aA8E23Fb1079EA71e0a56F48a2aA51851D8433D0");

alloy_sol_types::sol! {
    /// Minimal ERC-20 balance interface.
    #[derive(Debug, PartialEq, Eq)]
    interface IERC20 {
        function balanceOf(address account) external view returns (uint256);
    }
}

/// Conformance app: reads the storage-backed `balanceOf(0)` of the Sepolia USDT contract.
///
/// This is the call the checked-in offline fixtures were preflighted for, so the same
/// postcard-encoded `EthEvmInput` can drive every backend's conformance guest.
pub fn conformance_app<E: SteelGuestEnv>(env: &mut E) -> Result<U256, EthCallError> {
    env.call(
        SEPOLIA_USDT,
        &IERC20::balanceOfCall {
            account: Address::ZERO,
        },
    )
}
