# thunder

A minimal Solana **memo program** (written with [Pinocchio]) plus a **cranker**
that repeatedly sends memo transactions to it.

This reproduces the shape of [this mainnet transaction][ref-tx], which is three
instructions:

| # | Program | Instruction | Notes |
|---|---------|-------------|-------|
| 1 | ComputeBudget | `SetComputeUnitLimit` | data `[0x02, u32 units]` |
| 2 | ComputeBudget | `SetComputeUnitPrice` | data `[0x03, u64 µlamports/CU]` — the priority fee |
| 3 | Memo | *(log the memo)* | instruction data **is** the raw UTF-8 memo, no accounts, no discriminator |

The on-chain memo program emits two log lines, mirroring the reference program
`MemoC4tBSEBrYozTcz231ssFPXQuGqdg4ffsiX6YZkE`:

```text
Program log: Memo (len 12):
Program log: YOUR AD HERE
```

## Layout

```
program/   on-chain memo program (Pinocchio, compiles to a ~7.4 KB .so)
cranker/   off-chain bot that builds + signs + sends memo transactions
```

## Prerequisites

- Rust (stable)
- Solana CLI + `cargo build-sbf` (Agave toolchain)
- A funded keypair at `~/.config/solana/id.json`

## Build

```sh
# On-chain program -> target/deploy/memo_program.so
cargo build-sbf --manifest-path program/Cargo.toml

# Off-chain cranker
cargo build -p cranker
```

## Deploy (devnet)

```sh
solana program deploy target/deploy/memo_program.so \
  --program-id target/deploy/memo_program-keypair.json \
  --url https://api.devnet.solana.com
```

Currently deployed on devnet at:

```
DuDdJC2dRudX2wPhtiYFfvsZ1Pm8g5eqZR1RNmmBBRVZ
```

## Run the cranker

```sh
# Send 5 memos to the deployed program on devnet (defaults)
cargo run -p cranker

# Customize
cargo run -p cranker -- \
  --memo "gm" \
  --count 3 \
  --interval-ms 1500 \
  --compute-unit-limit 10000 \
  --compute-unit-price 1000
```

Useful flags (`cargo run -p cranker -- --help`):

| Flag | Default | Meaning |
|------|---------|---------|
| `-u, --url` | `https://api.devnet.solana.com` | RPC endpoint |
| `-k, --keypair` | `~/.config/solana/id.json` | fee payer / signer |
| `--program-id` | *(deployed id above)* | memo program to invoke |
| `-m, --memo` | `YOUR AD HERE` | memo text |
| `-n, --count` | `5` | number of transactions (`0` = forever) |
| `--interval-ms` | `1000` | delay between sends |
| `--compute-unit-limit` | `10000` | CU limit (instruction 1) |
| `--compute-unit-price` | `1000` | priority fee, µlamports/CU (instruction 2) |
| `--skip-confirm` | off | fire-and-forget (don't await confirmation) |
| `--airdrop` | `0` | request N SOL from the faucet first |

Each successful send prints a Solana Explorer link. Open one and check the
**Program Instruction Logs** to see the two memo log lines.

## Notes

- The cranker uses the solana 2.x client crates; the 4.1.x line currently has a
  dependency-resolution conflict (two `wincode` versions) that breaks the build.
- The ComputeBudget instructions are built by hand from their wire format so the
  code is self-contained and matches the decoded reference transaction exactly.

[Pinocchio]: https://github.com/anza-xyz/pinocchio
[ref-tx]: https://solscan.io/tx/2P1fShXYpSLeq298m5AykFPJhxQndUG6aiFpXVgfRY2egHH26C2hNGkts5SGzUkRkX4NBwvf33nZdXFUfsF5k1NN
