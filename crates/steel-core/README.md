# steel-core

zkVM-agnostic Ethereum (and EVM chain) state commitment validation, vendored from
[boundless-xyz/steel](https://github.com/boundless-xyz/steel) (see `VENDORED.md` at
the repo root for the pinned upstream commit).

Query Ethereum state from within any supported zkVM guest: the guest receives (or
requests through the VM) EIP-1186 storage proofs and block data, validates them
against a committed block hash, executes view calls with revm, and commits a
96-byte `Commitment` (`(uint256 id, bytes32 digest, bytes32 configID)`) that the
on-chain `Steel.sol` verifier checks.

This crate contains no zkVM dependencies. zkVM integration (input/output syscalls,
hash acceleration, guest→VM state/RPC) lives in the `steel-*` backend crates.
