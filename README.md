# Galdrion Public Specifications & Verification Suite

[![Solidity Security CI](https://github.com/GaldrionNetwork/galdrion-specs/actions/workflows/security-ci.yml/badge.svg)](https://github.com/GaldrionNetwork/galdrion-specs/actions/workflows/security-ci.yml)

Public protocol specifications, post-quantum readiness documentation, Solidity vault contracts, Foundry fuzz and invariant suites, and an independent live RPC verifier for Galdrion L1.

Galdrion's core L1 node binary is distributed under controlled access during active Testnet hardening. Every post-quantum claim in this repository can be tested directly against the live public Testnet RPC without running a local node.

## Quantum Readiness Summary

| Field | Galdrion Current Status |
| :--- | :--- |
| Chain | Galdrion (Testnet `641371`, Guarded Mainnet Alpha `64137`) |
| Signs With | `secp256k1` (`ECDSA`), `ML-DSA-65` (Type `0x7A` & Compact `0x7B`), `SLH-DSA-SHA2-128s` (`0x0101` & Dual-PQ `0x7B`), `WOTS+` Merkle (`GaldrionShieldVault`) |
| Key Exposure | After first spend (20-byte Keccak-256 hash addresses; Type `0x7B` omits the 1,952-byte pubkey after initial registration) |
| Key Rotation | Yes (Protocol v3 `0x0104` rotates EOA ML-DSA-65 keys in place with ECDSA migration and SLH-DSA recovery; `GaldrionShieldVault.rotateRoot` rotates WOTS+ roots in place) |
| Post-Quantum Stage | Testnet (4-validator ML-DSA-65 BFT Testnet `641371` live on Protocol v3 `#1455+` with Type `0x7A`/`0x7B` and precompiles `0x0100..0x0105`) |
| Post-Quantum Scheme | Lattice (`ML-DSA-65`, FIPS 204) and Hash-based (`SLH-DSA-SHA2-128s`, FIPS 205; `WOTS+` Keccak-256) |
| Usable Today | Experimental only (live on public Testnet; independent third-party audits scheduled prior to open mainnet) |

Full breakdown: [specs/QUANTUM_READINESS.md](specs/QUANTUM_READINESS.md).

## Repository Contents

- `specs/QUANTUM_READINESS.md`: cryptographic posture across transaction signing, validator seals, key exposure, key rotation, and audit status.
- `specs/PRECOMPILES.md`: binary input layouts, gas formulas, domain separation strings, and EIP-2718 Type `0x7A` / `0x7B` wire formats for `0x0100`, `0x0101`, and Protocol v3 precompiles `0x0103..0x0105`.
- `specs/PROTOCOL_V2.md`: Protocol v2 activation heights (`#600` Testnet, `#1` Mainnet), `GALDRION-HEADER-v2` and `receiptsRoot` encoding, calibrated `0x0101` gas (`120,000 + 6/word`), EIP-7825 transaction gas cap (`30M`), mempool/block bounds, BFT equivocation proofs, and disk-backed storage.
- `specs/PROTOCOL_V3_NATIVE_PQ_ENGINE.md`: Protocol v3 activation (`#1455` Testnet, `#1` Mainnet), `GaldrionPQ Core <-> GaldrionEVM` dual-layer design, Type `0x7B` compact PQ envelope (`36.4%` smaller), parallel batch verify (`0x0103`), Native PQ Key Registry / in-place key rotation / Dual-PQ lock / SLH-DSA emergency recovery (`0x0104`), Commit-Reveal Shield (`0x0105`), and new RPC methods.
- `specs/DYNAMIC_VALIDATORS.md`: on-chain `ML-DSA-65` dynamic validator governance at `0x0102`, Proof-of-Possession binding, BFT quorum rules, and `galdrion_validators` RPC schema.
- `contracts/`: Solidity sources for `QuantumVault.sol`, `GaldrionShieldVault.sol`, `GaldrionSwapDEX.sol`, `WrappedGALD.sol`, and `GaldrionERC20.sol`, plus Testnet `641371` deployment addresses.
- `test/`: zero-dependency Foundry unit, fuzz, and stateful invariant suites (`GaldrionShieldVault.t.sol` and `QuantumVault.t.sol`) verifying WOTS+ 1-bit tamper rejection, leaf replay guards, `rotateRoot()`, commit-reveal, reentrancy guards, Dual-PQ `0x0100` + `0x0101` co-signing, and 24-hour daily limit timelocks.
- `.github/workflows/security-ci.yml` and `SECURITY.md`: automated Foundry + Slither CI workflow and responsible disclosure policy.
- `verify/verify-live-pq.mjs`: zero-dependency Node.js script (Node 18+) that runs live positive and 1-bit tamper tests against `0x0100`, `0x0101`, and `0x0103` (`BATCH_PQ_VERIFY`), queries `0x0104`, `0x0105`, and `galdrion_pqAccount`, verifies Protocol v2 & v3 activation, checks `galdrion_validators` BFT state, and confirms deployed vault bytecode.
- `assets/rsz_galdrion.jpg`: canonical 400x400 chain icon.

## Live Verification

Run the standalone check with Node.js 18 or newer:

```bash
node verify/verify-live-pq.mjs
```

To target another endpoint, pass `--rpc`:

```bash
node verify/verify-live-pq.mjs --rpc https://rpc-testnet.galdrionscan.com
```

## Contract Security Testing (Foundry & Slither)

Run the full zero-dependency unit, fuzz, and invariant suite with gas benchmarks:

```bash
forge test -vv --gas-report
```

Measured gas on standard EVM (Solc 0.8.24, via-ir): `executeNative` averages 202,383 gas across 1,225 WOTS+ Merkle withdrawals, `rotateRoot` averages 212,415 gas across 721 in-place tree rotations, and `commitAction` takes 39,077 gas.

Run static analysis with Slither:

```bash
slither contracts/GaldrionShieldVault.sol --config-file slither.config.json --fail-medium
slither contracts/QuantumVault.sol --config-file slither.config.json --fail-medium
```

## Public Endpoints

| Network | Chain ID | JSON-RPC | WebSocket | Explorer |
| :--- | :--- | :--- | :--- | :--- |
| Galdrion Testnet | `641371` (`0x9c95b`) | `https://rpc-testnet.galdrionscan.com` | `wss://ws-testnet.galdrionscan.com/ws` | `https://testnet.galdrionscan.com` |
| Galdrion Mainnet (Guarded Alpha) | `64137` (`0xfa89`) | `https://rpc-mainnet.galdrionscan.com` | `wss://ws.galdrionscan.com/ws` | `https://galdrionscan.com` |

Documentation portal: https://docs.galdrion.com
