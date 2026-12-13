# Security Policy

## Scope

This repository publishes open-source MIT-licensed Solidity contracts, protocol specifications, automated Foundry test suites, and live Testnet verification tooling for Galdrion Network.

In-scope smart contracts:

- `contracts/GaldrionShieldVault.sol` (pure-EVM Keccak-256 WOTS+ Merkle vault, `rotateRoot()`, two-step commit-reveal, and factory)
- `contracts/QuantumVault.sol` (Dual-PQ `0x0100` ML-DSA-65 + `0x0101` SLH-DSA-128s vault with 24-hour daily limit timelock)
- `contracts/GaldrionSwapDEX.sol`, `contracts/WrappedGALD.sol`, and `contracts/GaldrionERC20.sol`

## Automated Verification Suite

Every push and pull request runs two automated checks in GitHub Actions (`.github/workflows/security-ci.yml`):

1. Foundry unit, fuzz, and stateful invariant tests (`forge test -vv --gas-report`) covering WOTS+ 1-bit tamper rejection, leaf-index replay protection, cross-chain and cross-vault domain separation, in-place `rotateRoot()`, commit-reveal mempool defenses, reentrancy guards, Dual-PQ AND-gate verification, and 24-hour cold-storage timelocks.
2. Slither static analysis against `GaldrionShieldVault.sol` and `QuantumVault.sol`, configured to fail CI on any High or Medium finding.

Automated fuzzing and static analysis improve baseline code hygiene, though they do not replace an independent human audit. An external third-party security review of `GaldrionShieldVault.sol` and its ERC-4337 / EIP-7579 recovery module is scheduled prior to open Mainnet launch.

## Reporting a Vulnerability

Please report security issues privately rather than opening a public GitHub issue.

- Contact: `contact@galdrion.com`
- Include reproduction steps, affected contract or precompile address, commit hash, and a minimal proof of concept if available.
- Initial acknowledgment target: within 48 hours.
- Coordinated disclosure: we will work with you to verify, patch, and credit confirmed findings before public disclosure.
