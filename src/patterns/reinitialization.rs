//! # 4. Account reinitialization
//!
//! **Risk:** an `initialize` instruction that can run twice overwrites
//! live state. The classic takeover: a vault is initialized by its owner
//! and funded; the attacker calls `initialize` again on the same account,
//! naming themselves authority, and withdraws everything. Variants reset
//! balances, counters, or "already claimed" flags.
//!
//! **Why it happens:** the handler writes fields unconditionally. Solana
//! accounts persist between instructions, so "this runs first" is an
//! assumption the program must enforce, not a property of the runtime.
//!
//! **Anchor fix:** use `init` (which fails if the account already exists
//! with data) and treat `init_if_needed` as dangerous — it is only safe
//! when the handler itself checks whether the account was already
//! initialized and refuses to reset meaningful state.
//!
//! ```text
//! #[account(init, payer = authority, space = 8 + Vault::INIT_SPACE,
//!           seeds = [b"vault", authority.key().as_ref()], bump)]
//! pub vault: Account<'info, Vault>,
//! ```
//!
//! The secure function below performs the equivalent guard by hand: an
//! explicit initialized flag, checked before any field is written, with
//! state left untouched on rejection.

use crate::{AccountView, Result, SecurityError};
use solana_pubkey::Pubkey;

/// Layout: is_initialized (1) || authority (32) || balance (u64 LE).
pub const VAULT_STATE_LEN: usize = 1 + 32 + 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultState {
    pub authority: Pubkey,
    pub balance: u64,
}

fn write_state(account: &mut AccountView, authority: &Pubkey) {
    account.data = vec![0u8; VAULT_STATE_LEN];
    account.data[0] = 1;
    account.data[1..33].copy_from_slice(authority.as_ref());
    // balance starts at 0; a fresh account's bytes are already zeroed.
}

/// Read the state back. Returns `None` for an uninitialized account.
pub fn read_state(account: &AccountView) -> Option<VaultState> {
    if account.data.len() != VAULT_STATE_LEN || account.data[0] != 1 {
        return None;
    }
    let mut authority_bytes = [0u8; 32];
    authority_bytes.copy_from_slice(&account.data[1..33]);
    let mut balance_bytes = [0u8; 8];
    balance_bytes.copy_from_slice(&account.data[33..41]);
    Some(VaultState {
        authority: Pubkey::new_from_array(authority_bytes),
        balance: u64::from_le_bytes(balance_bytes),
    })
}

/// Credit the vault (test setup / deposit path; not the pattern itself).
pub fn credit(account: &mut AccountView, amount: u64) -> Result<()> {
    let state = read_state(account).ok_or(SecurityError::InvalidDataLength)?;
    let new_balance = state
        .balance
        .checked_add(amount)
        .ok_or(SecurityError::ArithmeticOverflow)?;
    account.data[33..41].copy_from_slice(&new_balance.to_le_bytes());
    Ok(())
}

/// VULNERABLE: writes authority/balance unconditionally.
///
/// Calling it a second time silently transfers ownership of a funded
/// vault to whoever calls it.
pub fn initialize_vulnerable(account: &mut AccountView, authority: &Pubkey) -> Result<()> {
    // BUG: no check whether the account was already initialized.
    write_state(account, authority);
    Ok(())
}

/// SECURE: refuse to initialize an account that already holds state, and
/// leave its bytes untouched when refusing. Mirrors Anchor `init`.
pub fn initialize_secure(account: &mut AccountView, authority: &Pubkey) -> Result<()> {
    let already_initialized = account.data.len() == VAULT_STATE_LEN && account.data[0] == 1;
    if already_initialized {
        return Err(SecurityError::AlreadyInitialized);
    }
    if !account.data.is_empty() && account.data.iter().any(|&byte| byte != 0) {
        // Non-zero bytes we do not recognise: never overwrite unknown state.
        return Err(SecurityError::AlreadyInitialized);
    }
    write_state(account, authority);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Pubkey, Pubkey, Pubkey) {
        (
            Pubkey::new_from_array([7u8; 32]), // program
            Pubkey::new_from_array([1u8; 32]), // owner
            Pubkey::new_from_array([2u8; 32]), // attacker
        )
    }

    fn fresh_account(program_id: Pubkey) -> AccountView {
        AccountView::new(Pubkey::new_from_array([5u8; 32]), program_id).writable()
    }

    #[test]
    fn vulnerable_reinitialization_hijacks_funded_vault() {
        let (program_id, owner, attacker) = setup();
        let mut account = fresh_account(program_id);
        initialize_vulnerable(&mut account, &owner).expect("first init");
        credit(&mut account, 5_000).expect("fund the vault");

        initialize_vulnerable(&mut account, &attacker).expect("second init overwrites");
        let state = read_state(&account).expect("state readable");
        assert_eq!(state.authority, attacker, "ownership transferred");
        assert_eq!(state.balance, 0, "accounting reset by re-init");
    }

    #[test]
    fn secure_rejects_second_initialization_and_preserves_state() {
        let (program_id, owner, attacker) = setup();
        let mut account = fresh_account(program_id);
        initialize_secure(&mut account, &owner).expect("first init");
        credit(&mut account, 5_000).expect("fund the vault");
        let before = account.data.clone();

        assert_eq!(
            initialize_secure(&mut account, &attacker),
            Err(SecurityError::AlreadyInitialized)
        );
        assert_eq!(account.data, before, "state must be byte-identical");
        let state = read_state(&account).expect("state readable");
        assert_eq!(state.authority, owner);
        assert_eq!(state.balance, 5_000);
    }

    #[test]
    fn secure_rejects_overwriting_unknown_nonzero_state() {
        let (program_id, owner, _attacker) = setup();
        let mut account = fresh_account(program_id).with_data(vec![0xAB; VAULT_STATE_LEN]);

        assert_eq!(
            initialize_secure(&mut account, &owner),
            Err(SecurityError::AlreadyInitialized)
        );
    }

    #[test]
    fn secure_accepts_first_initialization() {
        let (program_id, owner, _attacker) = setup();
        let mut account = fresh_account(program_id);

        initialize_secure(&mut account, &owner).expect("first init succeeds");
        let state = read_state(&account).expect("state readable");
        assert_eq!(state.authority, owner);
        assert_eq!(state.balance, 0);
    }
}
