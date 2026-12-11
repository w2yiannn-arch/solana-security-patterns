//! # 1. Missing signer check
//!
//! **Risk:** anyone can act as any authority. On Solana, passing an account
//! into an instruction proves nothing about who sent the transaction —
//! account keys are public. The only proof of consent is the signature,
//! surfaced as `is_signer`. A program that compares the passed key against
//! the authority stored in state, but never checks `is_signer`, lets an
//! attacker simply pass the victim's pubkey and drain the vault.
//!
//! **Why it happens:** in raw Solana programs the check is one easily
//! forgotten line; in Anchor it happens when an authority is typed as
//! `AccountInfo<'info>` / `UncheckedAccount<'info>` instead of
//! `Signer<'info>`.
//!
//! **Anchor fix:** type the authority as `Signer<'info>` (Anchor rejects
//! non-signers before your handler runs) and bind it to state with
//! `#[account(has_one = authority)]` or an explicit `constraint`.
//!
//! ```text
//! #[derive(Accounts)]
//! pub struct Withdraw<'info> {
//!     #[account(mut, has_one = authority)]
//!     pub vault: Account<'info, Vault>,
//!     pub authority: Signer<'info>, // <- the check this pattern is about
//! }
//! ```

use crate::{AccountView, Result, SecurityError};
use solana_pubkey::Pubkey;

/// A vault whose funds may only be moved by `authority`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vault {
    pub authority: Pubkey,
    pub balance: u64,
}

/// VULNERABLE: checks *which* key was passed, never *whether it signed*.
///
/// An attacker who knows the authority's (public) pubkey can pass an
/// unsigned account with that key and withdraw everything.
pub fn withdraw_vulnerable(
    vault: &mut Vault,
    claimed_authority: &AccountView,
    amount: u64,
) -> Result<u64> {
    if claimed_authority.key != vault.authority {
        return Err(SecurityError::InvalidAuthority);
    }
    // BUG: `claimed_authority.is_signer` is never checked.
    vault.balance = vault
        .balance
        .checked_sub(amount)
        .ok_or(SecurityError::ArithmeticUnderflow)?;
    Ok(amount)
}

/// SECURE: the authority must both match the recorded key **and** have
/// signed. This is exactly what `Signer<'info>` + `has_one` enforces.
pub fn withdraw_secure(
    vault: &mut Vault,
    authority: &AccountView,
    amount: u64,
) -> Result<u64> {
    if !authority.is_signer {
        return Err(SecurityError::MissingSigner);
    }
    if authority.key != vault.authority {
        return Err(SecurityError::InvalidAuthority);
    }
    vault.balance = vault
        .balance
        .checked_sub(amount)
        .ok_or(SecurityError::ArithmeticUnderflow)?;
    Ok(amount)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Vault, Pubkey, Pubkey) {
        let authority = Pubkey::new_from_array([1u8; 32]);
        let attacker = Pubkey::new_from_array([2u8; 32]);
        let vault = Vault {
            authority,
            balance: 1_000,
        };
        (vault, authority, attacker)
    }

    #[test]
    fn vulnerable_allows_unsigned_impersonation() {
        let (mut vault, authority, _attacker) = setup();
        // Attacker passes the victim's public key without any signature.
        let impersonated = AccountView::new(authority, Pubkey::new_from_array([9u8; 32]));
        assert!(!impersonated.is_signer);

        let withdrawn = withdraw_vulnerable(&mut vault, &impersonated, 1_000)
            .expect("vulnerable version accepts the impersonation");
        assert_eq!(withdrawn, 1_000);
        assert_eq!(vault.balance, 0, "vault drained without a signature");
    }

    #[test]
    fn secure_rejects_unsigned_impersonation() {
        let (mut vault, authority, _attacker) = setup();
        let impersonated = AccountView::new(authority, Pubkey::new_from_array([9u8; 32]));

        assert_eq!(
            withdraw_secure(&mut vault, &impersonated, 1_000),
            Err(SecurityError::MissingSigner)
        );
        assert_eq!(vault.balance, 1_000, "funds must be untouched");
    }

    #[test]
    fn secure_rejects_signer_who_is_not_the_authority() {
        let (mut vault, _authority, attacker) = setup();
        // A real signature is not enough: it must be the recorded authority.
        let attacker_signed =
            AccountView::new(attacker, Pubkey::new_from_array([9u8; 32])).signer();

        assert_eq!(
            withdraw_secure(&mut vault, &attacker_signed, 1),
            Err(SecurityError::InvalidAuthority)
        );
        assert_eq!(vault.balance, 1_000);
    }

    #[test]
    fn secure_accepts_signed_authority() {
        let (mut vault, authority, _attacker) = setup();
        let signed = AccountView::new(authority, Pubkey::new_from_array([9u8; 32])).signer();

        assert_eq!(withdraw_secure(&mut vault, &signed, 400), Ok(400));
        assert_eq!(vault.balance, 600);
    }
}
