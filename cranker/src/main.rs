//! Cranker: an off-chain bot that repeatedly sends memo transactions.
//!
//! Each transaction mirrors the reference transaction
//! `2P1fShXYpSLeq298m5AykFPJhxQndUG6aiFpXVgfRY2egHH26C2hNGkts5SGzUkRkX4NBwvf33nZdXFUfsF5k1NN`,
//! which is three instructions in this exact order:
//!
//!   1. ComputeBudget: SetComputeUnitLimit
//!   2. ComputeBudget: SetComputeUnitPrice  (the priority fee)
//!   3. Memo program:  the UTF-8 memo bytes
//!
//! It signs with the payer keypair and fires one such transaction per loop
//! iteration ("cranks").

use std::{str::FromStr, thread, time::Duration};

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use solana_client::rpc_client::RpcClient;
use solana_sdk::{
    commitment_config::CommitmentConfig,
    instruction::Instruction,
    pubkey::Pubkey,
    signature::Signature,
    signer::{keypair::read_keypair_file, Signer},
    transaction::Transaction,
};

/// The on-chain ComputeBudget program (a native program at a fixed address).
const COMPUTE_BUDGET_PROGRAM_ID: &str = "ComputeBudget111111111111111111111111111111";

#[derive(Parser, Debug)]
#[command(about = "Crank memo transactions at a Pinocchio memo program", long_about = None)]
struct Args {
    /// RPC endpoint to send transactions to.
    #[arg(short, long, default_value = "https://api.devnet.solana.com")]
    url: String,

    /// Path to the payer keypair (fee payer + signer).
    #[arg(short, long, default_value = "~/.config/solana/id.json")]
    keypair: String,

    /// The memo program to invoke.
    #[arg(long, default_value = "DuDdJC2dRudX2wPhtiYFfvsZ1Pm8g5eqZR1RNmmBBRVZ")]
    program_id: String,

    /// The memo text to write on-chain.
    #[arg(short, long, default_value = "YOUR AD HERE")]
    memo: String,

    /// Compute unit limit (instruction 1). The reference tx used 605.
    #[arg(long, default_value_t = 10_000)]
    compute_unit_limit: u32,

    /// Priority fee in micro-lamports per compute unit (instruction 2).
    #[arg(long, default_value_t = 1_000)]
    compute_unit_price: u64,

    /// Number of transactions to send. 0 means run forever.
    #[arg(short = 'n', long, default_value_t = 5)]
    count: u64,

    /// Delay between transactions, in milliseconds.
    #[arg(long, default_value_t = 1_000)]
    interval_ms: u64,

    /// Fire-and-forget: don't wait for each transaction to confirm.
    #[arg(long)]
    skip_confirm: bool,

    /// Request this many SOL from the faucet before cranking (devnet/testnet only).
    #[arg(long, default_value_t = 0.0)]
    airdrop: f64,
}

/// Build a ComputeBudget `SetComputeUnitLimit` instruction.
///
/// Wire format (little-endian): `[0x02, u32 units]` — verified against the
/// reference tx, whose data decoded to `[2, 93, 2, 0, 0]` (limit = 605).
fn set_compute_unit_limit_ix(program: Pubkey, units: u32) -> Instruction {
    let mut data = Vec::with_capacity(5);
    data.push(0x02);
    data.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: program, accounts: vec![], data }
}

/// Build a ComputeBudget `SetComputeUnitPrice` instruction.
///
/// Wire format (little-endian): `[0x03, u64 micro_lamports_per_cu]` — verified
/// against the reference tx, whose data decoded to `[3, 244, 43, 211, 88, 1, 0, 0, 0]`.
fn set_compute_unit_price_ix(program: Pubkey, micro_lamports: u64) -> Instruction {
    let mut data = Vec::with_capacity(9);
    data.push(0x03);
    data.extend_from_slice(&micro_lamports.to_le_bytes());
    Instruction { program_id: program, accounts: vec![], data }
}

/// Build the memo instruction: the raw UTF-8 bytes *are* the instruction data,
/// with no accounts and no discriminator (matches the reference tx).
fn memo_ix(program: Pubkey, memo: &str) -> Instruction {
    Instruction {
        program_id: program,
        accounts: vec![],
        data: memo.as_bytes().to_vec(),
    }
}

/// The `?cluster=` suffix for explorer links, inferred from the RPC URL.
fn explorer_cluster_query(url: &str) -> &'static str {
    if url.contains("devnet") {
        "?cluster=devnet"
    } else if url.contains("testnet") {
        "?cluster=testnet"
    } else if url.contains("localhost") || url.contains("127.0.0.1") {
        "?cluster=custom"
    } else {
        "" // mainnet-beta is the explorer default
    }
}

fn expand_tilde(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{home}/{rest}");
        }
    }
    path.to_string()
}

fn main() -> Result<()> {
    let args = Args::parse();

    let payer = read_keypair_file(expand_tilde(&args.keypair))
        .map_err(|e| anyhow!("failed to read keypair `{}`: {e}", args.keypair))?;
    let program_id = Pubkey::from_str(&args.program_id)
        .with_context(|| format!("invalid program id `{}`", args.program_id))?;
    let compute_budget = Pubkey::from_str(COMPUTE_BUDGET_PROGRAM_ID).unwrap();

    let client = RpcClient::new_with_commitment(args.url.clone(), CommitmentConfig::confirmed());
    let cluster = explorer_cluster_query(&args.url);

    println!("cranker");
    println!("  rpc          : {}", args.url);
    println!("  payer        : {}", payer.pubkey());
    println!("  memo program : {program_id}");
    println!("  memo         : {:?}", args.memo);
    println!(
        "  cu limit     : {}   cu price: {} µlamports/cu",
        args.compute_unit_limit, args.compute_unit_price
    );

    // Optional faucet top-up (best effort).
    if args.airdrop > 0.0 {
        let lamports = (args.airdrop * 1_000_000_000.0) as u64;
        println!("\nrequesting airdrop of {} SOL ...", args.airdrop);
        match client.request_airdrop(&payer.pubkey(), lamports) {
            Ok(sig) => {
                // Wait for the airdrop to land before spending it.
                for _ in 0..30 {
                    if client.confirm_transaction(&sig).unwrap_or(false) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(500));
                }
                println!("airdrop confirmed: {sig}");
            }
            Err(e) => eprintln!("airdrop failed (continuing anyway): {e}"),
        }
    }

    match client.get_balance(&payer.pubkey()) {
        Ok(lamports) => {
            let sol = lamports as f64 / 1_000_000_000.0;
            println!("  balance      : {sol} SOL");
            if lamports == 0 {
                eprintln!(
                    "\nwarning: payer has 0 SOL. Fund it first, e.g.:\n  solana airdrop 2 {} --url {}",
                    payer.pubkey(),
                    args.url
                );
            }
        }
        Err(e) => eprintln!("could not fetch balance: {e}"),
    }

    println!();
    let mut sent = 0u64;
    let mut i = 0u64;
    loop {
        i += 1;

        let instructions = vec![
            set_compute_unit_limit_ix(compute_budget, args.compute_unit_limit),
            set_compute_unit_price_ix(compute_budget, args.compute_unit_price),
            memo_ix(program_id, &args.memo),
        ];

        let result: Result<Signature> = (|| {
            let blockhash = client
                .get_latest_blockhash()
                .context("failed to fetch latest blockhash")?;
            let tx = Transaction::new_signed_with_payer(
                &instructions,
                Some(&payer.pubkey()),
                &[&payer],
                blockhash,
            );
            let sig = if args.skip_confirm {
                client.send_transaction(&tx)?
            } else {
                client.send_and_confirm_transaction(&tx)?
            };
            Ok(sig)
        })();

        match result {
            Ok(sig) => {
                sent += 1;
                let status = if args.skip_confirm { "sent" } else { "confirmed" };
                println!("[{i}] {status}: {sig}");
                println!("     https://explorer.solana.com/tx/{sig}{cluster}");
            }
            Err(e) => eprintln!("[{i}] error: {e:#}"),
        }

        if args.count != 0 && i >= args.count {
            break;
        }
        thread::sleep(Duration::from_millis(args.interval_ms));
    }

    println!("\ndone: {sent}/{i} transaction(s) succeeded");
    Ok(())
}
