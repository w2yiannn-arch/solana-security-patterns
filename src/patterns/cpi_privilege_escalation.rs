//! # 6. CPI privilege escalation (signer-seeds misuse)
//!
//! **Risk:** `invoke_signed` lets your program sign on behalf of its PDAs.
//! That signature is only as safe as the seeds you feed it. If any part of
//! the seed set is caller-controlled — classically, "which user's vault"
//! taken from instruction data or an unchecked account — the attacker
//! asks your program to sign for the *victim's* PDA. The downstream
//! program sees a valid PDA signature and releases the victim's funds.
//! Your program has been turned into a confused deputy.
//!
//! **Why it happens:** the seeds are assembled from convenient inputs
//! ("the vault account they passed, the bump they passed") instead of
//! from authenticated state ("the signer of this transaction, the bump
//! stored at init").
//!
//! **Anchor fix:** build signer seeds inside the handler from the
//! authenticated authority and the stored canonical bump, and pass them
//! via `CpiContext::new_with_signer`. Never accept seed material, a bump,
//! or a "vault owner" from instruction data.
//!
//! ```text
//! // Bind the key first: `authority.key()` returns a temporary `Pubkey`,
//! // so borrowing `authority.key().as_ref()` into `seeds` does not compile
//! // (E0716, temporary dropped while borrowed).
//! let authority_key = authority.key();
//! let seeds = &[b"vault".as_ref(), authority_key.as_ref(), &[vault.bump]];
//! let signer_seeds = &[&seeds[..]];
//! let ctx = CpiContext::new_with_signer(
//!     token_program.to_account_info(),
//!     Transfer { from, to, authority: vault.to_account_info() },
//!     signer_seeds,
//! );
//! token::transfer(ctx, amount)?;
//! ```
//!
//! This module models the authorization decision that precedes the CPI:
//! *whose* PDA is the program about to sign for, and is that justified?

use crate::patterns::pda_bump::{canonical_vault_pda, require_canonical_bump, VAULT_SEED};
use crate::{AccountView, Result, SecurityError};
use solana_pubkey::Pubkey;

/// The outcome of authorizing a PDA-signed CPI: the PDA the program will
/// sign for. In a real program this is where `invoke_signed` happens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpiAuthorization {
    pub signer_pda: Pubkey,
}

/// VULNERABLE: the seed authority comes from the caller.
///
/// The attacker supplies the victim's pubkey as `seed_authority` (and the
/// victim vault's bump, which is public), and the program happily
/// authorizes signing for the victim's vault PDA. No signature from the
/// victim is ever required.
pub fn authorize_vault_cpi_vulnerable(
    program_id: &Pubkey,
    seed_authority_supplied_by_caller: &Pubkey,
    bump_supplied_by_caller: u8,
    vault_account: &Pubkey,
) -> Result<CpiAuthorization> {
    // BUG: seeds are attacker-chosen; the derived PDA is whoever they say.
    let derived = Pubkey::create_program_address(
        &[
            VAULT_SEED,
            seed_authority_supplied_by_caller.as_ref(),
            &[bump_supplied_by_caller],
        ],
        program_id,
    )
    .map_err(|_| SecurityError::InvalidPda)?;
    if &derived != vault_account {
        return Err(SecurityError::InvalidPda);
    }
    Ok(CpiAuthorization {
        signer_pda: derived,
    })
}

/// SECURE: seeds are built from the authenticated signer and the stored
/// canonical bump — nothing seed-shaped is accepted from the caller.
///
/// Three bindings are enforced:
/// 1. the authority actually signed (pattern 1),
/// 2. the bump is the canonical bump stored at init (pattern 3),
/// 3. the vault account is exactly the PDA those seeds derive.
pub fn authorize_vault_cpi_secure(
    program_id: &Pubkey,
    authority: &AccountView,
    stored_bump: u8,
    vault_account: &Pubkey,
) -> Result<CpiAuthorization> {
    if !authority.is_signer {
        return Err(SecurityError::MissingSigner);
    }
    let (canonical, canonical_bump) = canonical_vault_pda(program_id, &authority.key);
    // A valid-but-non-canonical stored bump is NonCanonicalBump; an
    // on-curve bump derives no PDA at all and is InvalidPda.
    require_canonical_bump(program_id, &authority.key, stored_bump, canonical_bump)?;
    if vault_account != &canonical {
        return Err(SecurityError::InvalidPda);
    }
    Ok(CpiAuthorization {
        signer_pda: canonical,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Pubkey, Pubkey, Pubkey) {
        (
            Pubkey::new_from_array([7u8; 32]), // program
            Pubkey::new_from_array([1u8; 32]), // victim
            Pubkey::new_from_array([2u8; 32]), // attacker
        )
    }

    #[test]
    fn vulnerable_signs_for_victims_vault_on_attackers_request() {
        let (program_id, victim, _attacker) = setup();
        let (victim_vault, victim_bump) = canonical_vault_pda(&program_id, &victim);

        // Attacker names the victim in the seeds; program signs anyway.
        let auth = authorize_vault_cpi_vulnerable(
            &program_id,
            &victim,
            victim_bump,
            &victim_vault,
        )
        .expect("vulnerable version signs for the victim PDA");
        assert_eq!(auth.signer_pda, victim_vault);
    }

    #[test]
    fn secure_attacker_cannot_reach_victims_vault() {
        let (program_id, victim, attacker) = setup();
        let (victim_vault, _victim_bump) = canonical_vault_pda(&program_id, &victim);
        let (_attacker_vault, attacker_bump) = canonical_vault_pda(&program_id, &attacker);
        let attacker_signed =
            AccountView::new(attacker, Pubkey::new_from_array([9u8; 32])).signer();

        // Seeds are derived from the attacker (the actual signer), so the
        // victim's vault can never be the derived PDA.
        assert_eq!(
            authorize_vault_cpi_secure(
                &program_id,
                &attacker_signed,
                attacker_bump,
                &victim_vault
            ),
            Err(SecurityError::InvalidPda)
        );
    }

    #[test]
    fn secure_rejects_unsigned_authority() {
        let (program_id, victim, _attacker) = setup();
        let (victim_vault, victim_bump) = canonical_vault_pda(&program_id, &victim);
        let unsigned_victim = AccountView::new(victim, Pubkey::new_from_array([9u8; 32]));

        assert_eq!(
            authorize_vault_cpi_secure(
                &program_id,
                &unsigned_victim,
                victim_bump,
                &victim_vault
            ),
            Err(SecurityError::MissingSigner)
        );
    }

    #[test]
    fn secure_rejects_non_canonical_stored_bump() {
        let (program_id, victim, _attacker) = setup();
        let (victim_vault, victim_bump) = canonical_vault_pda(&program_id, &victim);
        let victim_signed =
            AccountView::new(victim, Pubkey::new_from_array([9u8; 32])).signer();
        // A genuine non-canonical twin bump: valid (off-curve), so it
        // derives a real but different PDA. (Merely subtracting 1 from
        // the canonical bump would land on-curve for these seeds, which
        // is InvalidPda, not NonCanonicalBump — see the next test.)
        let twin_bump = (0..victim_bump)
            .rev()
            .find(|&bump| {
                Pubkey::create_program_address(
                    &[VAULT_SEED, victim.as_ref(), &[bump]],
                    &program_id,
                )
                .is_ok()
            })
            .expect("a non-canonical twin bump exists for these seeds");
        assert_ne!(twin_bump, victim_bump);

        assert_eq!(
            authorize_vault_cpi_secure(
                &program_id,
                &victim_signed,
                twin_bump,
                &victim_vault
            ),
            Err(SecurityError::NonCanonicalBump)
        );
    }

    #[test]
    fn secure_rejects_on_curve_stored_bump_as_invalid_pda() {
        let (program_id, victim, _attacker) = setup();
        let (victim_vault, victim_bump) = canonical_vault_pda(&program_id, &victim);
        let victim_signed =
            AccountView::new(victim, Pubkey::new_from_array([9u8; 32])).signer();
        // An on-curve bump derives no PDA at all: InvalidPda, not
        // NonCanonicalBump (that variant means valid but not canonical).
        let on_curve_bump = (0..=u8::MAX)
            .find(|&bump| {
                bump != victim_bump
                    && Pubkey::create_program_address(
                        &[VAULT_SEED, victim.as_ref(), &[bump]],
                        &program_id,
                    )
                    .is_err()
            })
            .expect("an on-curve bump exists for these seeds");

        assert_eq!(
            authorize_vault_cpi_secure(
                &program_id,
                &victim_signed,
                on_curve_bump,
                &victim_vault
            ),
            Err(SecurityError::InvalidPda)
        );
    }

    #[test]
    fn secure_authorizes_owners_own_vault() {
        let (program_id, victim, _attacker) = setup();
        let (victim_vault, victim_bump) = canonical_vault_pda(&program_id, &victim);
        let victim_signed =
            AccountView::new(victim, Pubkey::new_from_array([9u8; 32])).signer();

        let auth = authorize_vault_cpi_secure(
            &program_id,
            &victim_signed,
            victim_bump,
            &victim_vault,
        )
        .expect("owner can authorize their own vault CPI");
        assert_eq!(auth.signer_pda, victim_vault);
    }
}
