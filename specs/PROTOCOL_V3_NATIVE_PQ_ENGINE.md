# Galdrion Protocol v3: Native Post-Quantum Engine

Last updated: December 13, 2026.

Protocol v3 introduces a shared-block dual-engine design pairing a native protocol state layer (`GaldrionPQ Core`) directly with `GaldrionEVM`. Contracts in `GaldrionEVM` read pre-block `GaldrionPQ Core` snapshots through `STATICCALL` precompiles with zero bridge overhead, while top-level system actions commit deterministically at the end of each block for `block_number + 1`.

## 1. Deterministic Activation Schedule

| Network | Chain ID | Protocol v3 Activation Block | Historical Replay |
| :--- | :--- | :--- | :--- |
| Galdrion Testnet | `641371` (`0x9c95b`) | `#1455` (live) | Blocks `#0..#1454` stay unchanged |
| Galdrion Mainnet | `64137` (`0xfa89`) | `#1` | Genesis `#0` stays unchanged |

Header commitment continues using `GALDRION-HEADER-v2` with cryptographic `receiptsRoot`. Query `galdrion_info` on any node to verify `protocolVersion` (`3`), `v3ActivationBlock`, and the live `nativePqEngine` status block.

## 2. Compact Type `0x7B` Transaction Envelope

Type `0x7A` embeds the 1,952-byte `ML-DSA-65` public key on every spend. Under Protocol v3, an account's first Type `0x7A` transaction auto-registers its public key in `0x0104` (`PQ_ACCOUNT_MANAGER`), and all active consensus validators are registered automatically. From the next block onward, wallets can send compressed EIP-2718 Type `0x7B` transactions:

```text
envelope = 0x7B || rlp([
  chain_id,
  nonce,
  max_priority_fee_per_gas,
  max_fee_per_gas,
  gas_limit,
  to,
  value,
  input,
  access_list,
  sender,          // 20-byte account address
  key_epoch,       // u64 matching active registry epoch
  signature,       // 3,309-byte ML-DSA-65 signature
  slh_signature    // 0 bytes standard, or 7,856-byte SLH-DSA-128s co-signature
])
```

Signing and verification rules:

1. `signing_hash = keccak256(0x7B || rlp([chain_id, ..., access_list, sender, key_epoch]))`.
2. Sign `signing_hash` with `ML-DSA-65` under FIPS 204 context `"GALDRION-TX-v1"`. If `dual_pq_required` is enabled on `sender`, also sign `signing_hash` with `SLH-DSA-SHA2-128s` under FIPS 205 context `"GALDRION-TX-v1"`.
3. `key_epoch` must equal the account's current epoch in `0x0104`. Any in-flight mempool transaction signed under an older epoch becomes invalid as soon as a key rotation mines.
4. Measured wire size on live Testnet (`641371`): a native transfer shrinks from `5,312` bytes (Type `0x7A`) to `3,380` bytes (Type `0x7B`), saving `1,932` bytes (`36.4%`) across RPC ingress, P2P gossip, block frames, and on-disk storage.

## 3. Precompile `0x0103` (`BATCH_PQ_VERIFY`)

- Address: `0x0000000000000000000000000000000000000103`
- Execution: verifies 1 to 64 post-quantum signatures concurrently across CPU cores.
- Gas formula: `5,000` base + `22,000` per ML-DSA-65 entry + `96,000` per SLH-DSA-128s entry + `6` gas per 32-byte message word. Gas is checked before any verification runs.

### Input Frame

```text
count (1 byte, 1..=64) || entry_0 || entry_1 || ... || entry_{count-1}
```

Each entry starts with a 1-byte scheme tag:

| Tag | Scheme | Entry Payload Layout |
| :--- | :--- | :--- |
| `0x01` | Inline ML-DSA-65 | `pubkey(1952) \|\| sig(3309) \|\| msg_len(u16 BE) \|\| msg` |
| `0x02` | Inline SLH-DSA-128s | `pubkey(32) \|\| sig(7856) \|\| msg_len(u16 BE) \|\| msg` |
| `0x03` | Registry ML-DSA-65 | `address(20) \|\| sig(3309) \|\| msg_len(u16 BE) \|\| msg` |
| `0x04` | Registry SLH-DSA-128s | `address(20) \|\| sig(7856) \|\| msg_len(u16 BE) \|\| msg` |

### Output Frame (64 Bytes)

- Bytes `[0..32)`: big-endian `uint256` (`1` if every entry verified, `0` otherwise).
- Bytes `[32..64)`: big-endian `uint256` bitmask where bit `i` is `1` when entry `i` passed verification.

## 4. System Precompile `0x0104` (`PQ_ACCOUNT_MANAGER`)

Address: `0x0000000000000000000000000000000000000104`.

### Write Actions (Top-Level Transaction, `value == 0`)

| Tag | Action | Calldata Layout | Gas | Effect (at `H + 1`) |
| :--- | :--- | :--- | :--- | :--- |
| `0x01` | `RegisterKey` | `0x01 \|\| ml_pk(1952) \|\| pop_sig(3309)` | `35,000` | Migrates an unregistered account (including ECDSA EOAs) in place to ML-DSA-65 (`keyEpoch = 1`) and permanently PQ-locks the address. |
| `0x02` | `RotateKey` | `0x02 \|\| new_ml_pk(1952) \|\| pop_sig(3309)` | `35,000` | Replaces the active ML-DSA-65 key in place, increments `keyEpoch`, and immediately revokes the prior key. |
| `0x03` | `BindSlhKey` | `0x03 \|\| dual_flag(u8) \|\| slh_pk(32) \|\| slh_pop(7856)` | `125,000` | Binds a FIPS 205 SLH-DSA-128s backup key; `dual_flag = 1` enforces Dual-PQ signing on every outgoing transaction. |
| `0x04` | `EmergencyRecoveryRotate` | `0x04 \|\| target(20) \|\| new_ml_pk(1952) \|\| new_pop(3309) \|\| slh_rec_sig(7856)` | `155,000` | Any PQ wallet/relayer can rotate `target` to a fresh ML-DSA-65 key using `target`'s bound SLH-DSA-128s recovery key. |
| `0x05` | `SetDualPqMode` | `0x05 \|\| dual_flag(0\|1)` | `5,000` | Toggles Dual-PQ enforcement for accounts with a bound SLH-DSA key. Turning enforcement off requires a valid Dual-PQ transaction. |

Proof-of-Possession and recovery domain strings:

- ML-DSA PoP (`GALDRION-PQ-KEY-POP-v1`): `keccak256("GALDRION-PQ-KEY-POP-v1" || chain_id_be8 || genesis_hash || account || key_epoch_be8)`
- SLH-DSA PoP (`GALDRION-SLH-KEY-POP-v1`): `keccak256("GALDRION-SLH-KEY-POP-v1" || chain_id_be8 || genesis_hash || account || key_epoch_be8)`
- SLH-DSA Recovery (`GALDRION-SLH-RECOVERY-v1`): `keccak256("GALDRION-SLH-RECOVERY-v1" || chain_id_be8 || genesis_hash || target || next_epoch_be8 || keccak256(new_ml_pk))`

### Read Queries (`STATICCALL` from Solidity or `eth_call`)

| Tag | Query | Input Layout | Gas | Output |
| :--- | :--- | :--- | :--- | :--- |
| `0x10` | `getAccountInfo` | `0x10 \|\| addr(20)` | `1,500` | 160 bytes: `abi.encode(bool registered, uint64 keyEpoch, bool dualPqRequired, bytes32 mlDsaPkHash, bytes32 slhPkHash)` |
| `0x11` | `getMlDsaPublicKey` | `0x11 \|\| addr(20)` | `2,000` | Raw 1,952-byte active ML-DSA-65 public key (empty if unregistered) |
| `0x12` | `getSlhPublicKey` | `0x12 \|\| addr(20)` | `1,500` | Raw 32-byte SLH-DSA-128s public key (32 zero bytes if unset) |
| `0x13` | `verifyForAccount` | `0x13 \|\| addr(20) \|\| sig(3309) \|\| msg` | `25,000 + 6/word` | 32-byte word (`1` valid, `0` invalid) against `addr`'s active rotated key |

## 5. System Precompile `0x0105` (`COMMIT_REVEAL_SHIELD`)

Address: `0x0000000000000000000000000000000000000105`.

Bounded state limits prevent unbounded memory growth (`MAX_PENDING_COMMITS = 16,384`, `MAX_ACTIVE_REVEALS = 16,384`, `MIN_REVEAL_DELAY_BLOCKS = 1`, `COMMIT_TTL_BLOCKS = 256`, `REVEAL_TTL_BLOCKS = 64`). Expired entries prune deterministically at the end of each block.

Commitment formula:

```text
commitment = keccak256("GALDRION-COMMIT-v1" || sender(20) || salt(32) || payload_hash(32))
```

- Write `0x01 || commitment(32)` (`10,000` gas): records `(sender, commitment) -> block_number`.
- Write `0x02 || salt(32) || payload_hash(32)` (`10,000` gas): checks delay (`>= 1` block) and TTL (`<= 256` blocks), consumes the commitment (single-use), and records `(sender, payload_hash) -> block_number`.
- Read `0x10 || sender(20) || commitment(32)` (`1,000` gas): returns 32-byte commit block (`0` if absent/expired).
- Read `0x11 || sender(20) || payload_hash(32)` (`1,000` gas): returns 32-byte reveal block (`0` if absent/expired).
- Read `0x12 || sender(20) || payload_hash(32) || max_age_blocks(u64 BE)` (`1,000` gas): returns `1` if revealed within `max_age_blocks`, else `0`.

## 6. JSON-RPC Extensions

- `galdrion_pqAccount([address])`: returns `registered`, `pqLocked`, `keyEpoch`, `dualPqRequired`, `hasSlhBackup`, `mlDsaPublicKey`, `mlDsaPkHash`, `slhPublicKey`, `slhPkHash`, `registeredAtBlock`, `lastRotatedAtBlock`, and `rotationCount`.
- `galdrion_commitRevealStatus([sender, hash])`: returns `headBlock`, `commitBlock`, `revealBlock`, `minRevealBlock`, `commitExpiresAtBlock`, and `revealExpiresAtBlock`.
- `galdrion_info`: reports `protocolVersion`, `v3ActivationBlock`, and `nativePqEngine` live counts.

## 7. Live Testnet Evidence (`641371`)

Protocol v3 activated cleanly on the 4-validator Testnet (`Val0..Val3`, `3/4` ML-DSA-65 BFT quorum) at block `#1455` and completed full end-to-end live verification across blocks `#1455..#1460`:

- Block `#1455`: Protocol v3 activation (`protocolVersion = 3`).
- Block `#1456`: Compact Type `0x7B` transaction (`3,380` bytes vs `5,312` bytes for Type `0x7A`, saving `36.4%`).
- Block `#1457`: In-place key rotation (`epoch 0 -> 1`) at the same address, followed by live rejection of the revoked key.
- Block `#1458`: Protocol Dual-PQ SLH-DSA-128s binding, followed by live rejection of a single-signature transaction.
- Blocks `#1459` and `#1460`: Dual-PQ signed Commit and Reveal verified on-chain via `0x0103`, `0x0104`, and `0x0105`.
