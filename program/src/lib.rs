// Pinocchio's entrypoint macros reference `target_os = "solana"`, which is not a
// known cfg value on the host, so silence the resulting check-cfg lint. This has
// no effect on the SBF build.
#![allow(unexpected_cfgs)]

//! A minimal Solana "memo" program written with [Pinocchio].
//!
//! It interprets its raw instruction data as a UTF-8 string and writes it to
//! the transaction logs, mirroring the on-chain memo program observed at
//! `MemoC4tBSEBrYozTcz231ssFPXQuGqdg4ffsiX6YZkE`, which emits two log lines:
//!
//! ```text
//! Program log: Memo (len 12):
//! Program log: YOUR AD HERE
//! ```
//!
//! The program takes no accounts — the instruction data *is* the memo, with no
//! discriminator or serialization framing (just like SPL-Memo).
//!
//! [Pinocchio]: https://github.com/anza-xyz/pinocchio

use pinocchio::{entrypoint, AccountView, Address, ProgramResult};
use pinocchio_log::log;

// Sets up the program entrypoint together with Pinocchio's default bump
// allocator and panic handler. On non-Solana targets these expand to no-ops,
// so the crate still compiles for the host (e.g. `cargo build`/`cargo check`).
entrypoint!(process_instruction);

pub fn process_instruction(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    // Header line: "Memo (len N):". Default 200-byte log buffer is plenty.
    log!("Memo (len {}):", instruction_data.len() as u64);

    // Body line: the memo itself, interpreted as UTF-8. A Solana transaction
    // caps total size near 1232 bytes, so a 1024-byte buffer comfortably holds
    // any single-instruction memo; longer input is truncated in the log.
    match core::str::from_utf8(instruction_data) {
        Ok(memo) => {
            log!(1024, "{}", memo);
        }
        Err(_) => {
            log!("<invalid UTF-8>");
        }
    }

    Ok(())
}
