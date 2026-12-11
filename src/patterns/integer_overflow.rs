//! # 5. Integer overflow (checked arithmetic)
//!
//! **Risk:** balances, shares, and fees are `u64`/`u128` arithmetic. An
//! unchecked `balance + amount` that wraps turns a huge deposit into a
//! tiny balance (or, in share/price math, mints value from nothing); an
//! unchecked subtraction that underflows creates an astronomically large
//! balance. Fee math (`amount * fee_bps / 10_000`) overflows the
//! multiplication long before the division brings it back down.
//!
//! **Why it happens:** what unchecked arithmetic does on overflow depends
//! on the build profile. With `overflow-checks = true` it panics — on
//! Solana the program aborts and the transaction fails. The default
//! Anchor project template sets exactly that
//! (`[profile.release] overflow-checks = true`), so a stock Anchor
//! program panics rather than wraps. Wrapping is what you get when the
//! flag is absent or removed: plain release builds, non-Anchor programs
//! built without it, or a profile override that turns it off. Neither
//! outcome is acceptable for balance math — a silent wrap corrupts
//! accounting, and a panic is an untyped, transaction-killing failure
//! (an attacker who can trigger it can grief the instruction).
//!
//! **Fix:** `checked_add` / `checked_sub` / `checked_mul` everywhere a
//! value is attacker-influenced. Unlike both wrapping and panicking,
//! they return a typed, recoverable error the handler can propagate,
//! identically in every build profile. Widen to `u128` for intermediate
//! products, then convert back with a checked conversion. Anchor does
//! not do this for you — it is plain Rust discipline in the handler.
//!
//! The vulnerable functions use explicit `wrapping_*` so the wrap is
//! deterministic in every build profile; that is the behaviour unchecked
//! `+`/`-`/`*` exhibits in a build *without* overflow checks.

use crate::{Result, SecurityError};

/// A token vault balance in base units.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenVault {
    pub balance: u64,
}

/// VULNERABLE deposit: wraps past `u64::MAX`.
pub fn deposit_vulnerable(vault: &mut TokenVault, amount: u64) {
    // BUG: unchecked addition. Without overflow checks this is what
    // `+=` does; with them (Anchor template) it would panic instead.
    vault.balance = vault.balance.wrapping_add(amount);
}

/// SECURE deposit: overflow is an error, and the balance is unchanged.
pub fn deposit_secure(vault: &mut TokenVault, amount: u64) -> Result<()> {
    vault.balance = vault
        .balance
        .checked_add(amount)
        .ok_or(SecurityError::ArithmeticOverflow)?;
    Ok(())
}

/// VULNERABLE withdraw: underflow wraps to a near-`u64::MAX` balance.
pub fn withdraw_vulnerable(vault: &mut TokenVault, amount: u64) {
    // BUG: unchecked subtraction.
    vault.balance = vault.balance.wrapping_sub(amount);
}

/// SECURE withdraw: withdrawing more than the balance is an error.
pub fn withdraw_secure(vault: &mut TokenVault, amount: u64) -> Result<()> {
    vault.balance = vault
        .balance
        .checked_sub(amount)
        .ok_or(SecurityError::ArithmeticUnderflow)?;
    Ok(())
}

/// VULNERABLE fee: `amount * fee_bps` overflows before the division.
pub fn fee_vulnerable(amount: u64, fee_bps: u64) -> u64 {
    // BUG: multiplication wraps, so a large amount pays a tiny fee.
    amount.wrapping_mul(fee_bps) / 10_000
}

/// SECURE fee: widen the intermediate product to `u128`, then convert
/// back with a checked conversion. `fee_bps` is also range-checked —
/// a fee above 100% (10_000 bps) is a configuration error, reported as
/// [`SecurityError::InvalidFeeBps`], not as an arithmetic overflow:
/// nothing overflowed, the input is simply out of range.
pub fn fee_secure(amount: u64, fee_bps: u64) -> Result<u64> {
    if fee_bps > 10_000 {
        return Err(SecurityError::InvalidFeeBps);
    }
    let fee = (amount as u128)
        .checked_mul(fee_bps as u128)
        .ok_or(SecurityError::ArithmeticOverflow)?
        / 10_000;
    u64::try_from(fee).map_err(|_| SecurityError::ArithmeticOverflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vulnerable_deposit_wraps_past_max() {
        let mut vault = TokenVault { balance: u64::MAX };
        deposit_vulnerable(&mut vault, 1);
        assert_eq!(vault.balance, 0, "deposit wrapped the balance to zero");
    }

    #[test]
    fn secure_deposit_rejects_overflow_and_preserves_balance() {
        let mut vault = TokenVault { balance: u64::MAX };
        assert_eq!(
            deposit_secure(&mut vault, 1),
            Err(SecurityError::ArithmeticOverflow)
        );
        assert_eq!(vault.balance, u64::MAX);
    }

    #[test]
    fn vulnerable_withdraw_underflows_to_huge_balance() {
        let mut vault = TokenVault { balance: 10 };
        withdraw_vulnerable(&mut vault, 11);
        assert_eq!(vault.balance, u64::MAX, "underflow minted a huge balance");
    }

    #[test]
    fn secure_withdraw_rejects_underflow() {
        let mut vault = TokenVault { balance: 10 };
        assert_eq!(
            withdraw_secure(&mut vault, 11),
            Err(SecurityError::ArithmeticUnderflow)
        );
        assert_eq!(vault.balance, 10);
    }

    #[test]
    fn vulnerable_fee_wraps_to_near_zero() {
        // 2^62 * 10_000 overflows u64; the wrapped product divided by
        // 10_000 is far below the true 100% fee of 2^62.
        let amount = 1u64 << 62;
        assert!(fee_vulnerable(amount, 10_000) < amount / 2);
    }

    #[test]
    fn secure_fee_is_exact_for_large_amounts() {
        let amount = 1u64 << 62;
        assert_eq!(fee_secure(amount, 10_000), Ok(amount), "100% fee");
        assert_eq!(fee_secure(amount, 2_500), Ok(amount / 4), "25% fee");
        assert_eq!(fee_secure(1_000_000, 25), Ok(2_500), "0.25% fee");
    }

    #[test]
    fn secure_fee_rejects_bps_above_one_hundred_percent() {
        // Out-of-range configuration, not an overflow: the error variant
        // must say so, so callers/triage do not chase phantom arithmetic.
        assert_eq!(
            fee_secure(1_000, 10_001),
            Err(SecurityError::InvalidFeeBps)
        );
        assert_ne!(
            fee_secure(1_000, 10_001),
            Err(SecurityError::ArithmeticOverflow)
        );
        // The boundary itself is a legitimate 100% fee.
        assert_eq!(fee_secure(1_000, 10_000), Ok(1_000));
    }

    #[test]
    fn secure_deposit_and_withdraw_round_trip() {
        let mut vault = TokenVault { balance: 0 };
        deposit_secure(&mut vault, 1_000).expect("deposit");
        withdraw_secure(&mut vault, 400).expect("withdraw");
        assert_eq!(vault.balance, 600);
    }
}
