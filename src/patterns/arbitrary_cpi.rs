//! # 7. Arbitrary CPI (program ID validation)
//!
//! **Risk:** a CPI invokes whatever program account it is handed. If the
//! "token program" account comes from the caller and is never checked
//! against the real SPL Token program ID, the attacker passes *their own*
//! program instead. Their program receives your accounts — including any
//! PDA signer privilege you attached — and none of what the real token
//! program would have enforced happens: it can skip the transfer entirely
//! while reporting success, so your accounting credits the attacker for a
//! deposit that never arrived (fake success), and it can spend the signer
//! privilege you attached in further CPIs of its own — for example,
//! invoking the real token program with your PDA as the transfer
//! authority over token accounts that PDA controls. The runtime still
//! bounds the damage: a program may only mutate the data of, or debit
//! lamports from, accounts it owns, so the attacker program cannot
//! directly rewrite your program's accounts. (Nor can it re-enter your
//! program: Solana forbids indirect reentrancy — A calls B calls A is
//! rejected with `ReentrancyNotAllowed`; only direct self-recursion,
//! A calls A, is permitted.)
//!
//! **Why it happens:** the instruction builder serializes correctly and
//! the CPI "works" in testing with the genuine program, so the missing
//! identity check is invisible until someone substitutes the account.
//!
//! **Anchor fix:** type program accounts as `Program<'info, Token>` /
//! `Program<'info, System>` — Anchor pins the account key to the known
//! program ID *and* requires `executable == true`. With raw `invoke`,
//! compare the key yourself before building the instruction, as the
//! secure function does; note that function models only the ID-pinning
//! half of Anchor's check — [`AccountView`] has no
//! `executable` field, so production code must check that flag too.
//!
//! ```text
//! #[derive(Accounts)]
//! pub struct Deposit<'info> {
//!     pub token_program: Program<'info, Token>, // ID pinned by Anchor
//!     pub system_program: Program<'info, System>,
//! }
//! ```

use crate::{AccountView, Result, SecurityError};
use solana_pubkey::Pubkey;
use std::str::FromStr;

/// The SPL Token program ID. A production program hard-codes (or, via
/// Anchor's `Program<'info, Token>`, implicitly pins) this value — it is
/// never taken from instruction data or an unchecked account.
pub fn spl_token_program_id() -> Pubkey {
    Pubkey::from_str("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")
        .expect("hard-coded SPL Token program ID is valid base58")
}

/// A validated CPI target: the program that will actually be invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpiTarget {
    pub program_id: Pubkey,
}

/// VULNERABLE: invokes whatever program account the caller supplied.
///
/// Returns the target so tests can show the attacker's program being
/// accepted as the "token program".
pub fn prepare_token_cpi_vulnerable(supplied_program: &AccountView) -> Result<CpiTarget> {
    // BUG: `supplied_program.key` is never compared to the SPL Token ID.
    Ok(CpiTarget {
        program_id: supplied_program.key,
    })
}

/// SECURE: the supplied account must be exactly the expected program.
/// This is the ID-pinning half of Anchor's `Program<'info, Token>`
/// check — Anchor additionally requires `executable == true`, which
/// [`AccountView`] does not model, so production code must verify that
/// flag separately.
pub fn prepare_token_cpi_secure(supplied_program: &AccountView) -> Result<CpiTarget> {
    if supplied_program.key != spl_token_program_id() {
        return Err(SecurityError::InvalidProgramId);
    }
    Ok(CpiTarget {
        program_id: supplied_program.key,
    })
}

/// Generic form for any expected program (system program, a specific
/// AMM, ...): same check, caller-chosen expectation. The expectation
/// must come from a constant/config in your program — if the *expected*
/// ID also comes from the caller, the check is theater.
pub fn prepare_cpi_secure(
    supplied_program: &AccountView,
    expected_program_id: &Pubkey,
) -> Result<CpiTarget> {
    if &supplied_program.key != expected_program_id {
        return Err(SecurityError::InvalidProgramId);
    }
    Ok(CpiTarget {
        program_id: supplied_program.key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vulnerable_accepts_attacker_program_as_token_program() {
        let attacker_program_id = Pubkey::new_from_array([66u8; 32]);
        let supplied = AccountView::new(attacker_program_id, Pubkey::new_from_array([9u8; 32]));

        let target = prepare_token_cpi_vulnerable(&supplied)
            .expect("vulnerable version invokes the attacker's program");
        assert_eq!(target.program_id, attacker_program_id);
        assert_ne!(target.program_id, spl_token_program_id());
    }

    #[test]
    fn secure_rejects_attacker_program() {
        let supplied = AccountView::new(
            Pubkey::new_from_array([66u8; 32]),
            Pubkey::new_from_array([9u8; 32]),
        );

        assert_eq!(
            prepare_token_cpi_secure(&supplied),
            Err(SecurityError::InvalidProgramId)
        );
    }

    #[test]
    fn secure_rejects_lookalike_program_id() {
        // One byte different from the real SPL Token ID is a different
        // program. Prefix/similarity checks would be a bug; equality only.
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(spl_token_program_id().as_ref());
        bytes[31] ^= 1;
        let lookalike = AccountView::new(
            Pubkey::new_from_array(bytes),
            Pubkey::new_from_array([9u8; 32]),
        );

        assert_eq!(
            prepare_token_cpi_secure(&lookalike),
            Err(SecurityError::InvalidProgramId)
        );
    }

    #[test]
    fn secure_accepts_real_spl_token_program() {
        let supplied = AccountView::new(
            spl_token_program_id(),
            Pubkey::new_from_array([9u8; 32]),
        );

        let target = prepare_token_cpi_secure(&supplied).expect("real token program accepted");
        assert_eq!(target.program_id, spl_token_program_id());
    }

    #[test]
    fn generic_check_pins_any_expected_program() {
        let expected = Pubkey::new_from_array([11u8; 32]);
        let genuine = AccountView::new(expected, Pubkey::new_from_array([9u8; 32]));
        let impostor = AccountView::new(
            Pubkey::new_from_array([12u8; 32]),
            Pubkey::new_from_array([9u8; 32]),
        );

        assert_eq!(
            prepare_cpi_secure(&genuine, &expected).map(|t| t.program_id),
            Ok(expected)
        );
        assert_eq!(
            prepare_cpi_secure(&impostor, &expected),
            Err(SecurityError::InvalidProgramId)
        );
    }
}
