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
//! #[derive(Accounts)]
//! pub struct Initialize<'info> {
//!     #[account(init, payer = authority, space = 8 + Vault::INIT_SPACE,
//!               seeds = [b"vault", authority.key().as_ref()], bump)]
//!     pub vault: Account<'info, Vault>,
//!     #[account(mut)]
//!     pub authority: Signer<'info>,
//!     pub system_program: Program<'info, System>,
//! }
//!
//! // In the handler, persist the canonical bump Anchor derived, so later
//! // instructions can pin it with `bump = vault.bump` (pattern 3):
//! ctx.accounts.vault.bump = ctx.bumps.vault;
//! ```
//!
//! The secure function below performs the core guard by hand: an
//! explicit initialized flag, checked before any field is written, with
//! state left untouched on rejection.
//!
//! **Caveat — identity binding:** that guard is only part of what Anchor
//! `init` + `seeds` gives you. [`initialize_secure`] does not check that
//! the account *is* the expected vault PDA for this authority
//! (`account.key`), that it is owned by (or being assigned to) your
//! program, that the authority signed, or anything about rent/space —
//! it will happily initialize any fresh, zeroed account it is handed,
//! for any authority named. Preventing *re*-initialization is the check
//! this pattern isolates; a production `initialize` must additionally
//! bind the account's address to the authority (the `seeds` above),
//! require the authority's signature, and create/fund the account
//! properly. Do not read "secure" here as "complete initializer".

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
///
/// Crediting an account that was never initialized is
/// [`SecurityError::NotInitialized`] — but only empty or all-zero data
/// means that: there is simply no state yet. Non-zero bytes that do not
/// parse as state are corrupt, not fresh: a wrong length is
/// [`SecurityError::InvalidDataLength`], and the right length with an
/// initialized flag other than 1 (e.g. 2, or 0 over non-zero fields) is
/// [`SecurityError::MalformedData`].
pub fn credit(account: &mut AccountView, amount: u64) -> Result<()> {
    let state = match read_state(account) {
        Some(state) => state,
        None if account.data.iter().all(|&byte| byte == 0) => {
            // Empty or zeroed account: never initialized.
            return Err(SecurityError::NotInitialized);
        }
        None if account.data.len() == VAULT_STATE_LEN => {
            // Right size, non-zero bytes, but the initialized flag is
            // not 1: corrupt state, not a fresh account.
            return Err(SecurityError::MalformedData);
        }
        None => return Err(SecurityError::InvalidDataLength),
    };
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

/// SECURE (for this pattern): refuse to initialize an account that
/// already holds state, and leave its bytes untouched when refusing.
///
/// Caveat: unlike Anchor `init` with `seeds`, this does **not** bind the
/// account's identity — it never checks `account.key` against the
/// expected PDA for `authority`, the account owner, or that the
/// authority signed. It isolates the re-initialization guard; see the
/// module docs for what a production initializer must add.
pub fn initialize_secure(account: &mut AccountView, authority: &Pubkey) -> Result<()> {
    // Any non-zero byte means state we must not overwrite — whether it
    // is a vault this program initialized (flag byte 1) or bytes we do
    // not recognize. Only an empty or fully zeroed account is fresh.
    if account.data.iter().any(|&byte| byte != 0) {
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
    fn credit_before_initialization_is_not_initialized_not_bad_length() {
        let (program_id, _owner, _attacker) = setup();

        // Fresh, empty account.
        let mut fresh = fresh_account(program_id);
        assert_eq!(
            credit(&mut fresh, 100),
            Err(SecurityError::NotInitialized)
        );

        // Allocated and zeroed, but never initialized.
        let mut zeroed = fresh_account(program_id).with_data(vec![0u8; VAULT_STATE_LEN]);
        assert_eq!(
            credit(&mut zeroed, 100),
            Err(SecurityError::NotInitialized)
        );
    }

    #[test]
    fn credit_with_malformed_data_is_invalid_data_length() {
        let (program_id, _owner, _attacker) = setup();
        // Non-zero bytes of the wrong length: malformed, not merely
        // uninitialized.
        let mut malformed = fresh_account(program_id).with_data(vec![0xAB; 10]);
        assert_eq!(
            credit(&mut malformed, 100),
            Err(SecurityError::InvalidDataLength)
        );
    }

    #[test]
    fn credit_with_corrupt_flag_is_malformed_not_not_initialized() {
        let (program_id, owner, _attacker) = setup();

        // Right length, but the initialized flag is 2: corrupt state.
        // NotInitialized is reserved for fresh/zeroed accounts.
        let mut flag_two = fresh_account(program_id);
        initialize_secure(&mut flag_two, &owner).expect("first init");
        flag_two.data[0] = 2;
        assert_eq!(
            credit(&mut flag_two, 100),
            Err(SecurityError::MalformedData)
        );

        // Flag cleared to 0 over otherwise non-zero state: also corrupt,
        // not fresh — a fresh account would be all zeros.
        let mut flag_zero = fresh_account(program_id);
        initialize_secure(&mut flag_zero, &owner).expect("first init");
        credit(&mut flag_zero, 500).expect("fund the vault");
        flag_zero.data[0] = 0;
        assert_eq!(
            credit(&mut flag_zero, 100),
            Err(SecurityError::MalformedData)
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
