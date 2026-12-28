# Plan: the non-ZK call-proof path and `BatchHard`

Two deliverables, in order:

1. **A non-ZK implementation of the call-proof semantics** — the *same* "call `target` with
   `data` (gas limit `g`) and get `ret`" claim, but proven **directly in the EVM** as an actual
   view call (`staticcall`), with no zkVM, no commitment, no receipt. This is the cheap, always-
   available mode; the zkVM call-proof stays the mode for arbitrary gas / historical state.
2. **`BatchHard`** — a pluggable, upgradeable, permissionless (ownership renounced at creation)
   companion to [`blohard.social`](https://blohard.social)'s `Board`, separate from the main
   Board contract: **one transaction verifies, submits and forwards fees for many posts at
   once**, using either the zkVM call-proof or the non-ZK call-proof as its pluggable verifier.

---

## 1. Non-ZK call proofs

### The claim is the same; the proof is a view call

The zkVM call-proof (`crates/steel-callproof`, `contracts/src/CallProof.sol`) proves:

```
call(target, data, gasLimit) -> (success, gasUsed, returnData)   at block B
```

with `gasLimit` *arbitrary* (the EIP-7825 tx cap is lifted in the guest), and the result committed
in a journal authenticated by a zkVM receipt + a Steel commitment against block `B`.

The **non-ZK** implementation proves the *identical claim* `call(target, data, gasLimit) ->
success/returnData` by simply executing it **as a real view call inside the EVM** at the current
block:

```solidity
(bool ok, bytes memory ret) = target.staticcall{gas: gasLimit}(data);
```

Why `staticcall`: the whole call-proof utility is for **view** calls (state reads, signature
verification, nested proofs). `eth_call` semantics with no state carryover between calls is exactly
what a `staticcall` is. (A non-static op would need `call` and a revert; the utility's contract
is view calls, so `staticcall` is the honest primitive and it keeps the caller's own state safe.)

The gas cap differs, and that is the *only* semantic difference from the zkVM mode:

| mode | state | gas limit | proof |
| --- | --- | --- | --- |
| zkVM (Steel call-proof) | any recent block `B` (≤ ~8191 blocks back) | arbitrary (unbounded by the tx) | receipt + Steel commitment |
| non-ZK (direct `staticcall`) | **current** block only | **bounded by the caller's remaining gas** — no free lunch | none; the call *is* the proof |

So the non-ZK path is for "I want the answer now, from current state, and I can afford the gas in
this transaction"; the zkVM path is for "the work is too heavy for my own transaction, or state
must be pinned to an older block".

### Where it lives

`contracts/src/CallProof.sol` gains the peer interface and a non-ZK implementation of the same
verifier surface:

```solidity
/// @notice A call and its expected outcome, as a consumer asks about it.
struct CallQuery {
    address target;
    bytes data;
    uint64 gasLimit;
}

/// @notice The verifier seam: "prove `query` returned `expectedReturn`". Implemented by the zkVM
///         verifier (`CallProofVerifier`) and by the direct, non-ZK implementation
///         (`CallProofDirect`), so a consumer can swap one for the other.
interface ICallProof {
    function requireCallReturnRaw(CallQuery calldata q, bytes calldata expectedReturn)
        external
        view
        returns (uint64 gasUsed);
}
```

- `CallProofDirect` (new contract in `CallProof.sol`): executes
  `q.target.staticcall{gas: q.gasLimit}(q.data)`, reverts on failure or a return mismatch (by
  hash, like the zkVM verifier), returns `gasUsed` measured with `gasleft()` delta.
- `CallProofVerifier` already has `requireCallReturnRaw`; it gains a `CallQuery` overload so both
  implement `ICallProof` with the *same* signature.
- **A library function** too, `CallProof.directReturn(address, bytes, uint64)` for consumers that
  want the raw outcome without a verifier contract.

This is deliberately *not* a separate proof system: same claim, same return-mismatch revert, same
`gasUsed` return. The consumer chooses `CallProofVerifier` (zkVM) or `CallProofDirect` (non-ZK).

---

## 2. `BatchHard`

### What blohard is, and the seam

`github.com/blohard/protocol` (MIT, `deployments.json` on Base + Base Sepolia):

- `Board` (`0xca3E637985f1866b92e56fCf82Bae7cbf479c7Bf` on both chains) — immutable, ownerless,
  no admin, no fees. Two storage slots per message.
- `post(bytes32 contentHash, uint64 parentId, address replyGate, bytes gateData) -> uint64 id`
- `postBySig(author, contentHash, parentId, replyGate, nonce, deadline, sig, gateData) -> uint64 id`
  — EIP-712 `("Board", "1")`, unordered bit-map nonces, deadline, ERC-1271 fallback for contract
  authors. **Anyone may submit**; `msg.sender` pays gas and gains nothing else. `gateData` is
  deliberately not signed (the gate must re-check it).
- gates (`IReplyGate.canReply`, STATICCALL), `setReplyGate`, `setAuthorGate`, `invalidateNonces`,
  `getMessage`, `authorOf`, `exists`, `replyGate`, `authorGate`, `effectiveGate`, `checkReply`,
  `nextId`, `nonceBitmap`, `DOMAIN_SEPARATOR`.

`Board` has no batching and no fees, so a batcher cannot be built *inside* it. `BatchHard` is a
**separate contract** that speaks `IBoard` and is therefore not canonical unless blohard
canonicalizes the spinoff — the point of keeping it separate.

### The design

```
one BatchHard transaction:
  verify  ->  submit  ->  forward fees
```

- **verify — a pluggable seam.** Each batch is either
  - *non-ZK* (`BatchHard` executes the posts' gate-relevant view calls inline, `staticcall`), or
  - *zkVM* (`CallProofVerifier.require …` / `ICallProof` — the call-proof proof, arbitrary gas),
  and the outcome is the same: the batch knows each post is allowed and what ids it produces.
  The pluggable piece is an `ICallProof` (already defined above) plus a **batch verifier** seam
  (`IBatchHardVerifier`) so a caller can supply any proof system that answers the same
  `(posts) -> outcomes` question. `batchhard` accepts either.
- **submit.** `Board.postBySig` per post (the batch supplies each author's signed post; the
  submitter never needs its own key), or `Board.post` for the batch's own author. Every post is
  one `postBySig` call; the batch is one transaction for all of them.
- **forward fees.** `Board` is fee-less, so the fee model is BatchHard's own: the submitter pays
  gas, and each **author** (or a fee payer named by the author) pays a per-post fee to the
  submitter (or the fee is forwarded to the protocol sink). The fee split is explicit and
  capped; a batch reverts instead of silently under-paying.

### Pluggable, upgradeable, owner per implementation

- **Pluggable**: the verification seam is `IVerifier` (`verify(board, posts, proof) -> Verdict`).
  Two implementations ship: `DirectVerifier` (non-ZK — the policy view call made directly in the
  EVM through `CallProofDirect`) and `ZkVerifier` (the call-proof seam: `abi.encode(journal, seal)`
  proves the same policy call). A batch names the verifier it uses; the owner registers more.
- **Governed (G-8)**: `BatchHard` is a *core* behind a `GovernedProxy` over the shared
  `MultiBeacon` id `steel.BatchHard` (= id 0). There is no `owner`, no `_authorizeUpgrade`, no
  `upgradeToAndCall`; upgrades are the beacon's governance-structure decision (a
  `FutarchyStructure` over the executor, or a `CommitteeStructure`). Per-instance config lives in
  an ERC-7201 namespaced slot set by `initialize`.
- **`setVerifier` is a config action, separate from the beacon structure**: the core stores an
  injected `authority` (`IGovernanceAuthority`) and allows `setVerifier` when
  `authority.isAuthorized(address(this), msg.sender, msg.sig, msg.data)`. During bootstrap a
  `bootstrapOwner` (named at `initialize`) may configure and hands the gate to a governance object
  once with `setAuthority`; after handover the bootstrap owner is retired. In production the
  authority is a governance object (a `GovernanceExecutor` or `Committee`), never a bootstrap EOA.
- **No bootstrap owner = never configurable**: `create(board, verifier, address(0))` leaves
  `bootstrapOwner = 0`, so nobody can call `setVerifier` or `setAuthority`.
- **The factory is permissionless and stateless**: `BatchHardFactory.create(board, verifier, owner)`
  deploys a `GovernedProxy(beacon, steel.BatchHard, initCall)`; anyone may call it and names the
  bootstrap owner. It holds no privileges and is not itself proxied. The beacon must have
  `steel.BatchHard` registered before a proxy can be deployed (the `GovernedProxy` ctor reverts
  `UnknownId`).

### Deliverables

| path | what |
| --- | --- |
| `contracts/src/CallProof.sol` | `CallQuery`, `ICallProof` (`requireQueryReturnRaw` + `requireQuerySuccess`), `CallProofDirect` (non-ZK), `CallProofVerifier` implementing the seam with `proof = abi.encode(journal, seal)` |
| `contracts/src/batchhard/IBoard.sol` | the `Board` slice BatchHard speaks (signatures unchanged from `blohard/protocol`) |
| `contracts/src/batchhard/IBatchHard.sol` | `Post`, `Verdict`, the `IVerifier` seam, events/errors |
| `contracts/src/batchhard/BatchHard.sol` | the batch contract: verify (pluggable) → submit (`postBySig` loop) → forward fees + refund; a core (`Initializable7201`), ERC-7201 storage, `initialize(board, verifier, bootstrapOwner)`, authority-gated `setVerifier` |
| `contracts/src/batchhard/BatchHardFactory.sol` | permissionless `GovernedProxy` deployer over the `MultiBeacon` id `steel.BatchHard`; stateless |
| `contracts/src/batchhard/BatchHardVerifiers.sol` | `IBatchPolicy`, `DirectVerifier` (non-ZK), `ZkVerifier` (call-proof) |
| `contracts/test/BatchHard.t.sol` | 25 Foundry tests (incl. governance: beacon id, no in-core upgrade, authority handover, futarchy gate) |
| `contracts/test/CallProof.t.sol` | non-ZK direct-path tests (7) + seam parity (2) |

## Status

Implemented and green: 82 Foundry tests (25 BatchHard, 7 LightClient, 45 CallProof/Steel).

G-8 (governance link wave): `BatchHard` is a core behind a `GovernedProxy` over the shared
`MultiBeacon` (`steel.BatchHard` = id 0). The governance package is the pinned git submodule `lib/governance`
(`https://github.com/mythdao-gh/governance` @ `a66909f`); the foundry remapping is
`governance/=../lib/governance/src/`.
