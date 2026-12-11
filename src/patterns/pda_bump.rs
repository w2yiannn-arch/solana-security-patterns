//! # 3. PDA seed canonicalization / bump seed validation
//!
//! **Risk:** for a given seed set, *many* bumps produce a valid off-curve
//! PDA — `find_program_address` returns the canonical one (the first found
//! searching down from 255), but e.g. bump 252 may also be off-curve and
//! yields a *different* address for the same seeds. A program that accepts
//! a caller-supplied bump and only checks "seeds + bump derive the passed
//! account" therefore accepts several distinct "vault" accounts per
//! authority. State splits across them: deposits land in the canonical
//! vault while accounting, limits, or one-time flags are checked against
//! a non-canonical twin the attacker created.
//!
//! **Why it happens:** `create_program_address` succeeding feels like
//! validation. It only proves the address is *a* PDA for those seeds,
//! not *the* PDA your program initialized.
//!
//! **Anchor fix:** declare the seeds and let Anchor derive the canonical
//! address; store the bump at init and pin it afterwards.
//!
//! ```text
//! #[account(
//!     mut,
//!     seeds = [b"vault", authority.key().as_ref()],
//!     bump = vault.bump, // canonical bump stored at init, never caller input
//! )]
//! pub vault: Account<'info, Vault>,
//! ```
//!
//! Seed hygiene matters too: use a fixed domain prefix (`b"vault"`) and
//! fixed-length seeds (a 32-byte pubkey) so different seed tuples cannot
//! collide by concatenation — `["ab", "c"]` vs `["a", "bc"]`.

use crate::{Result, SecurityError};
use solana_pubkey::Pubkey;

/// Domain-separation prefix for vault PDAs.
pub const VAULT_SEED: &[u8] = b"vault";

/// The canonical vault PDA for `authority` under `program_id`, with its
/// canonical bump. This is the one address initialization creates.
pub fn canonical_vault_pda(program_id: &Pubkey, authority: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[VAULT_SEED, authority.as_ref()], program_id)
}

/// VULNERABLE: accepts any bump the caller supplies, as long as
/// seeds + bump derive the passed account.
///
/// Returns the accepted address so tests can show a non-canonical twin
/// being treated as the authority's vault.
pub fn validate_vault_pda_vulnerable(
    program_id: &Pubkey,
    authority: &Pubkey,
    supplied_account: &Pubkey,
    supplied_bump: u8,
) -> Result<Pubkey> {
    // BUG: the bump comes from the caller and is never compared against
    // the canonical bump.
    let derived = Pubkey::create_program_address(
        &[VAULT_SEED, authority.as_ref(), &[supplied_bump]],
        program_id,
    )
    .map_err(|_| SecurityError::InvalidPda)?;
    if &derived != supplied_account {
        return Err(SecurityError::InvalidPda);
    }
    Ok(derived)
}

/// SECURE: derive the canonical PDA ourselves and require both the
/// account and the bump to match it exactly.
///
/// Honest comparison with Anchor's `seeds = [...], bump = vault.bump`:
/// the outcome is the same *provided the stored bump really is the
/// canonical one* (as it is when init stored `ctx.bumps.vault`), but
/// the mechanisms differ. Anchor's constraint derives the address once
/// with the stored bump (`create_program_address`) — cheap, but it
/// trusts the stored value: had a non-canonical bump somehow been
/// stored at init, the constraint would happily validate the twin.
/// This function instead re-runs `find_program_address` on every call,
/// which proves canonicality from scratch and trusts nothing stored —
/// stronger, but it pays the bump search (repeated hashing/off-curve
/// checks, i.e. more compute units) every time. Production Anchor
/// programs normally take the cheaper stored-bump route and rely on
/// init having stored the canonical bump into an owner-checked account.
pub fn validate_vault_pda_secure(
    program_id: &Pubkey,
    authority: &Pubkey,
    supplied_account: &Pubkey,
    supplied_bump: u8,
) -> Result<Pubkey> {
    let (canonical, canonical_bump) = canonical_vault_pda(program_id, authority);
    if supplied_bump != canonical_bump {
        return Err(SecurityError::NonCanonicalBump);
    }
    if supplied_account != &canonical {
        return Err(SecurityError::InvalidPda);
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Find a non-canonical bump that still derives a valid (off-curve)
    /// PDA for the same seeds — the attacker's twin vault.
    fn non_canonical_twin(
        program_id: &Pubkey,
        authority: &Pubkey,
        canonical_bump: u8,
    ) -> (Pubkey, u8) {
        (0..canonical_bump)
            .rev()
            .find_map(|bump| {
                Pubkey::create_program_address(
                    &[VAULT_SEED, authority.as_ref(), &[bump]],
                    program_id,
                )
                .ok()
                .map(|address| (address, bump))
            })
            .expect("a non-canonical bump exists for these seeds")
    }

    fn setup() -> (Pubkey, Pubkey) {
        (
            Pubkey::new_from_array([7u8; 32]),
            Pubkey::new_from_array([1u8; 32]),
        )
    }

    #[test]
    fn vulnerable_accepts_non_canonical_twin_vault() {
        let (program_id, authority) = setup();
        let (canonical, canonical_bump) = canonical_vault_pda(&program_id, &authority);
        let (twin, twin_bump) = non_canonical_twin(&program_id, &authority, canonical_bump);
        assert_ne!(twin, canonical, "twin is a different address");
        assert_ne!(twin_bump, canonical_bump);

        let accepted =
            validate_vault_pda_vulnerable(&program_id, &authority, &twin, twin_bump)
                .expect("vulnerable version accepts the twin");
        assert_eq!(accepted, twin);
    }

    #[test]
    fn secure_rejects_non_canonical_bump() {
        let (program_id, authority) = setup();
        let (_canonical, canonical_bump) = canonical_vault_pda(&program_id, &authority);
        let (twin, twin_bump) = non_canonical_twin(&program_id, &authority, canonical_bump);

        assert_eq!(
            validate_vault_pda_secure(&program_id, &authority, &twin, twin_bump),
            Err(SecurityError::NonCanonicalBump)
        );
    }

    #[test]
    fn secure_rejects_wrong_account_even_with_canonical_bump() {
        let (program_id, authority) = setup();
        let (_canonical, canonical_bump) = canonical_vault_pda(&program_id, &authority);
        let unrelated = Pubkey::new_from_array([42u8; 32]);

        assert_eq!(
            validate_vault_pda_secure(&program_id, &authority, &unrelated, canonical_bump),
            Err(SecurityError::InvalidPda)
        );
    }

    #[test]
    fn secure_rejects_another_authoritys_vault() {
        let (program_id, authority) = setup();
        let other_authority = Pubkey::new_from_array([2u8; 32]);
        let (other_vault, other_bump) = canonical_vault_pda(&program_id, &other_authority);

        // The other vault is canonical — for someone else. Seeds bind the
        // PDA to this authority, so it must not validate here.
        assert!(
            validate_vault_pda_secure(&program_id, &authority, &other_vault, other_bump)
                .is_err()
        );
    }

    #[test]
    fn secure_accepts_canonical_vault() {
        let (program_id, authority) = setup();
        let (canonical, canonical_bump) = canonical_vault_pda(&program_id, &authority);

        assert_eq!(
            validate_vault_pda_secure(&program_id, &authority, &canonical, canonical_bump),
            Ok(canonical)
        );
    }
}
