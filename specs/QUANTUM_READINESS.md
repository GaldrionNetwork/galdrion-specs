# Galdrion Quantum Readiness Specification

Last updated: December 13, 2026.

This document records Galdrion's current cryptographic state across transaction signing, validator consensus seals, public key exposure, key rotation, and third-party audit status. Every parameter below matches the running node implementation and deployed Solidity contracts on public Testnet (`641371`).

## Summary Matrix

| Criterion | Status | Evidence & Notes |
| :--- | :--- | :--- |
| Signs With | `secp256k1` (`ECDSA`), `ML-DSA-65` (FIPS 204), `SLH-DSA-SHA2-128s` (FIPS 205), `WOTS+` Merkle | Standard EVM txs stay enabled for MetaMask/viem compatibility unless `--strict-pq` is set; Type `0x7A` and compact Type `0x7B` sign natively with ML-DSA-65 and optional protocol Dual-PQ (ML-DSA-65 + SLH-DSA-128s); smart vaults verify `0x0100`, `0x0101`, `0x0103`, `0x0104`, or pure-Keccak WOTS+. |
| Key Exposure | After first spend | ECDSA addresses use `keccak256(pk)[12..]`. Native PQ addresses use `keccak256("GALDRION-PQ-ADDR" \|\| pk)[12..]`. Public keys stay hidden behind a 160-bit hash until the first spend; after registration in `0x0104`, Type `0x7B` omits the 1,952-byte key on every subsequent transaction. |
| Key Rotation | Yes | Under Protocol v3 (Testnet `#1455+`), `0x0104` rotates EOA ML-DSA-65 keys in place (including ECDSA-to-PQ migration and SLH-DSA-128s emergency recovery) while keeping the exact same `0x...` address. `GaldrionShieldVault.rotateRoot` rotates WOTS+ Merkle roots in place across EVM chains. |
| Post-Quantum Stage | Testnet | Native Type `0x7A` & Compact Type `0x7B` transactions, precompiles `0x0100..0x0105`, and 4-validator ML-DSA-65 BFT seals are live on public Testnet `641371`. Mainnet `64137` is in Guarded Mainnet Alpha with genesis `#0` intact. |
| Post-Quantum Scheme | Lattice + Hash-based | NIST FIPS 204 `ML-DSA-65` (module-lattice, Category 3), NIST FIPS 205 `SLH-DSA-SHA2-128s` (stateless SHA-256 hash-based, Category 1), and Keccak-256 `WOTS+` Merkle trees (`w = 16`, 67 chains). |
| Usable Today | Experimental only | Users can send Type `0x7A` txs and deploy `QuantumVault` or `GaldrionShieldVault` on public Testnet today. External third-party audits of the node, precompiles, and wallet have not been completed yet. |

## Post-Quantum Plan

Galdrion includes post-quantum verification in the execution layer from genesis. Both NIST-standardized families are active on public Testnet `641371`:

1. Lattice signatures via NIST FIPS 204 (`ML-DSA-65`) for native Type `0x7A` user transactions, validator block seals, and EVM precompile `0x0100`.
2. Stateless hash-based signatures via NIST FIPS 205 (`SLH-DSA-SHA2-128s`) for EVM precompile `0x0101`, giving smart vaults a second independent cryptographic assumption with zero lattice reliance.
3. Chain-agnostic Keccak-256 `WOTS+` Merkle vaults (`GaldrionShieldVault`) that verify signatures in pure EVM bytecode with optional 2-step commit-reveal mempool protection.

Nodes also implement a `--strict-pq` consensus flag that rejects classical ECDSA transactions at mempool and block execution time. On current Testnet (`641371`), `--strict-pq` is set to `false` so standard EVM tooling (MetaMask, Hardhat, Foundry, viem) works alongside native PQ wallets during onboarding.

Open mainnet milestones before requesting production-ready status:

- Multi-validator BFT quorum operation across independent operators using ML-DSA-65 attestations.
- Independent third-party security audits covering the native verification precompiles (`0x0100..0x0105`), `QuantumVault.sol`, `GaldrionShieldVault.sol`, and the Galdrion PQ Wallet extension.
- Public release tags and reproducible builds for verifier nodes.

## Public Keys Exposed

All account types on Galdrion derive 20-byte addresses through Keccak-256 hashing:

- Standard EVM EOAs derive addresses from the last 20 bytes of `keccak256(uncompressed_secp256k1_pubkey)`. The raw public key becomes recoverable from `(v, r, s)` only after the first outgoing transaction.
- Native Type `0x7A` ML-DSA-65 accounts derive addresses from `keccak256("GALDRION-PQ-ADDR" || pk)[12..]`. The 1,952-byte public key is serialized inside the signed EIP-2718 envelope on the first spend. Once an address is derived from an ML-DSA-65 key, the node PQ-locks that address and rejects any ECDSA transaction claiming to originate from it.
- SLH-DSA-SHA2-128s helper addresses derive from `keccak256("GALDRION-SLH-ADDR" || pk)[12..]`.
- `QuantumVault` stores only the 20-byte `pqOwner` and the 32-byte `pqPublicKeyHash = keccak256(ownerPublicKey)` on deployment. The full 1,952-byte key is passed in calldata only during vault execution.
- `GaldrionShieldVault` stores only a 32-byte `merkleRoot` and 32-byte `pubSeed`. Each WOTS+ leaf is consumed once, and optional commit-reveal hides the signature until a prior block confirms the commitment hash.

## Key Rotation

Protocol v3 (active on Testnet since block `#1455` and Mainnet from `#1`) adds native protocol-level key rotation for all EOAs alongside contract-level vault rotation:

- Native EOA rotation (`0x0104`, `PQ_ACCOUNT_MANAGER`): any registered PQ account calls `ACTION_ROTATE_KEY` (`0x02`) with a Proof-of-Possession signature from the new ML-DSA-65 key to rotate in place, increment `keyEpoch`, and immediately revoke the old key while keeping the exact same 20-byte address, balances, nonces, and token approvals. Existing ECDSA EOAs can migrate in place via `ACTION_REGISTER_KEY` (`0x01`), which permanently disables ECDSA on that address.
- SLH-DSA-128s Dual-PQ and emergency recovery (`0x0104`): accounts can bind an independent FIPS 205 SLH-DSA-128s key via `ACTION_BIND_SLH_KEY` (`0x03`), optionally requiring both lattice and hash-based signatures on every Type `0x7B` transaction. If the primary ML-DSA-65 key is lost, any PQ relayer can submit `ACTION_EMERGENCY_RECOVERY_ROTATE` (`0x04`) authorized by the offline SLH-DSA-128s key to restore control in place.
- `GaldrionShieldVault` (`contracts/GaldrionShieldVault.sol`) supports full in-place key rotation on any EVM chain through `rotateRoot(newMerkleRoot, newPubSeed, newTreeHeight, ...)`, replacing an exhausted or compromised WOTS+ Merkle tree at the same vault address.
- `QuantumVault` (`contracts/QuantumVault.sol`) stores `pqOwner` and `pqPublicKeyHash` as `immutable` and supports in-place Dual-PQ upgrades via `enableDualPq(bytes32 newSlhPublicKey)`.

## Usable Today

Current usability is classified as `Experimental only`:

- Precompiles `0x0100` (`ML-DSA-65`, `30,000 + 6/word`), `0x0101` (`SLH-DSA-128s`, Protocol v2 `120,000 + 6/word`), `0x0103` (`BATCH_PQ_VERIFY` multi-core parallel batch verifier), `0x0104` (`PQ_ACCOUNT_MANAGER`), and `0x0105` (`COMMIT_REVEAL_SHIELD`) are live on public Testnet `641371` and verifiable via `node verify/verify-live-pq.mjs`.
- Public Testnet `641371` runs a 4-validator `ML-DSA-65` BFT quorum (`3/4` threshold, `f = 1` fault tolerance) with Protocol v2 (`#600+`), Protocol v3 (`#1455+`), and 5-minute idle BFT liveness heartbeats.
- Native Type `0x7A` (`Block #209`, tx `0x61672e7ecd10129a34ffb8ab5402fe271fda49226fdc7c20d166974d0402bf3c`) and Protocol v3 Compact Type `0x7B`, in-place key rotation, Dual-PQ bind, and Commit-Reveal (`Blocks #1455..#1460`) are confirmed on public Testnet.
- `QuantumVaultFactory` (`0x4db535865e2936a4b6254bc744d23f10c20064eb`) and `GaldrionShieldFactory` (`0x6F87E53eb053db4174E6f5fd59E4D848e8f406d9`) are deployed on Testnet `641371` and pass automated Foundry fuzz/invariant + Slither CI (0 High, 0 Medium).
- Independent external security audits are not yet finished. Until public audit reports are published and open multi-validator mainnet is live, users should treat all contracts and wallets as experimental.

## Signatures

### Transaction Signatures

- Curves and schemes: `secp256k1` (`ECDSA`, legacy / EIP-2930 / EIP-1559 / EIP-7702) and native `ML-DSA-65` (EIP-2718 Type `0x7A`).
- Native Type `0x7A` parameters: 1,952-byte public key, 3,309-byte deterministic FIPS 204 signature, domain context `GALDRION-TX-v1`.
- Smart-contract verification: `0x0100` verifies 1,952-byte ML-DSA-65 keys and 3,309-byte signatures with an empty FIPS 204 context; `0x0101` verifies 32-byte SLH-DSA-SHA2-128s keys and 7,856-byte signatures with an empty FIPS 205 context.

### Validator Signatures

- Curve and scheme: `ML-DSA-65` (NIST FIPS 204, lattice). No ECDSA or BLS12-381 keys are used for block sealing.
- Every block header is sealed by the block proposer under FIPS 204 domain context `GALDRION-SEAL-v1` (3,309-byte signature). Multi-validator attestations use the same ML-DSA-65 scheme.
- JSON-RPC block responses expose the active seal scheme directly in the `galdrionSealScheme` field (`"ML-DSA-65"`).

## Primary Sources

- Precompile & Type `0x7A` / `0x7B` wire specification: `specs/PRECOMPILES.md`
- Protocol v2 & core hardening specification: `specs/PROTOCOL_V2.md`
- Protocol v3 Native Post-Quantum Engine specification: `specs/PROTOCOL_V3_NATIVE_PQ_ENGINE.md`
- Dynamic validator governance specification: `specs/DYNAMIC_VALIDATORS.md`
- Dual-PQ smart vault contract: `contracts/QuantumVault.sol`
- Hash-based WOTS+ vault with `rotateRoot`: `contracts/GaldrionShieldVault.sol`
- Testnet `641371` deployed factory addresses: `contracts/deployments/641371.json` and `contracts/deployments/shield-641371.json`
- Live RPC & precompile verification script: `verify/verify-live-pq.mjs`
- Public Testnet block `#209` (ML-DSA-65 seal + Type `0x7A` tx): `https://testnet.galdrionscan.com`
- Chainlist registry entries: `DefiLlama/chainlist` PR `#3378` and PR `#3434`
- Documentation portal: `https://docs.galdrion.com/#quantum-readiness`
