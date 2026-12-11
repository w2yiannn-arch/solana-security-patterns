//! # Solana Security Patterns
//!
//! Executable, educational examples of seven vulnerability patterns that
//! recur in Solana program audits, each shown twice:
//!
//! * a **vulnerable** function that skips one specific check, and
//! * a **secure** function that performs the check and returns a specific
//!   [`SecurityError`] when it fails.
//!
//! Unit tests in every module prove both directions: the vulnerable version
//! accepts the malicious input, and the secure version rejects it while
//! still accepting legitimate input.
//!
//! ## Design: why this is a host-testable crate, not a deployed program
//!
//! The account-validation logic that decides whether an instruction is safe
//! is plain Rust over account metadata. Modeling that metadata directly
//! (see [`AccountView`]) keeps every check runnable with `cargo test` on
//! any machine — no validator, no BPF toolchain, no network — while the
//! PDA patterns still use real derivation from `solana-pubkey`
//! (`find_program_address` / `create_program_address`, including the real
//! ed25519 off-curve check).
//!
//! Each module documents the equivalent Anchor constraint that enforces the
//! same check declaratively in a production program (`Signer<'info>`,
//! `Account<'info, T>`, `seeds`/`bump`, `init`, `checked_*`,
//! `CpiContext::new_with_signer`, `Program<'info, T>`). The point of the
//! hand-written checks here is to show exactly what those constraints are
//! protecting you from — and what you must write yourself when you drop
//! down to raw `AccountInfo`s. The Anchor snippets in the module docs are
//! illustrative (shown as text, not compiled) — read them as sketches of
//! the production constraint, not as drop-in code. The crate's own code
//! compiles, and its pattern logic (plus the error/builder plumbing) is
//! exercised by the test suite; that is a claim about the checks shown
//! here, not a proof that every line or branch is covered.
//!
//! ## Patterns
//!
//! 1. [`patterns::missing_signer`] — trusting a pubkey without a signature.
//! 2. [`patterns::missing_owner`] — trusting account data you do not own.
//! 3. [`patterns::pda_bump`] — accepting a non-canonical PDA bump.
//! 4. [`patterns::reinitialization`] — re-initializing live state.
//! 5. [`patterns::integer_overflow`] — unchecked arithmetic on balances.
//! 6. [`patterns::cpi_privilege_escalation`] — signing a CPI with
//!    attacker-chosen PDA seeds.
//! 7. [`patterns::arbitrary_cpi`] — invoking an attacker-supplied program.
//!
//! > **Warning:** every `vulnerable_*` function in this crate is
//! > intentionally insecure. It exists so the tests can demonstrate the
//! > attack. Never copy a `vulnerable_*` function into a real program.

pub mod patterns;

use solana_pubkey::Pubkey;
use std::fmt;

/// A minimal, owned view of the `AccountInfo` fields that account
/// validation actually inspects.
///
/// In a real program these come from `solana_program::account_info::
/// AccountInfo` (or Anchor's account wrappers, which check several of them
/// for you):
///
/// | `AccountView` field | On-chain source |
/// |---|---|
/// | `key` | `account_info.key` |
/// | `owner` | `account_info.owner` |
/// | `is_signer` | `account_info.is_signer` |
/// | `is_writable` | `account_info.is_writable` |
/// | `lamports` | `account_info.lamports()` |
/// | `data` | `account_info.data.borrow()` |
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountView {
    pub key: Pubkey,
    pub owner: Pubkey,
    pub is_signer: bool,
    pub is_writable: bool,
    pub lamports: u64,
    pub data: Vec<u8>,
}

impl AccountView {
    /// An account owned by `owner`, neither signer nor writable, empty data.
    pub fn new(key: Pubkey, owner: Pubkey) -> Self {
        Self {
            key,
            owner,
            is_signer: false,
            is_writable: false,
            lamports: 0,
            data: Vec::new(),
        }
    }

    pub fn signer(mut self) -> Self {
        self.is_signer = true;
        self
    }

    pub fn writable(mut self) -> Self {
        self.is_writable = true;
        self
    }

    pub fn with_lamports(mut self, lamports: u64) -> Self {
        self.lamports = lamports;
        self
    }

    pub fn with_data(mut self, data: Vec<u8>) -> Self {
        self.data = data;
        self
    }
}

/// Specific rejection reasons returned by the secure implementations.
///
/// Distinct variants (instead of a single opaque error) matter in audits
/// and in production debugging alike: a failing check should say *which*
/// invariant was violated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityError {
    /// The claimed authority did not sign the transaction.
    MissingSigner,
    /// The account's key does not match the authority recorded in state.
    InvalidAuthority,
    /// The account is not owned by the expected program.
    InvalidOwner,
    /// Account data does not start with the expected discriminator.
    InvalidDiscriminator,
    /// Account data has the wrong length for the expected layout.
    InvalidDataLength,
    /// Account data has the expected length but its contents are not a
    /// valid state (e.g. an initialized flag that is neither 0 nor 1, or
    /// a cleared flag over non-zero fields). Distinct from
    /// [`SecurityError::NotInitialized`], which means fresh/zeroed.
    MalformedData,
    /// The supplied account is not the PDA derived from the expected seeds.
    InvalidPda,
    /// The supplied bump is valid (off-curve) but is not the canonical bump
    /// returned by `find_program_address`.
    NonCanonicalBump,
    /// The account has already been initialized; initializing again would
    /// overwrite live state.
    AlreadyInitialized,
    /// The account has not been initialized yet, so there is no state to
    /// operate on. Distinct from malformed data: the account is simply
    /// fresh/zeroed.
    NotInitialized,
    /// A fee in basis points above 10_000 (100%). A configuration/input
    /// range error — nothing overflowed.
    InvalidFeeBps,
    /// Checked arithmetic overflowed.
    ArithmeticOverflow,
    /// Checked arithmetic underflowed (e.g. withdrawing more than held).
    ArithmeticUnderflow,
    /// The CPI target program ID does not match the expected program.
    InvalidProgramId,
}

impl fmt::Display for SecurityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            SecurityError::MissingSigner => "authority account did not sign",
            SecurityError::InvalidAuthority => "account key does not match recorded authority",
            SecurityError::InvalidOwner => "account is not owned by the expected program",
            SecurityError::InvalidDiscriminator => "account discriminator mismatch",
            SecurityError::InvalidDataLength => "account data length mismatch",
            SecurityError::MalformedData => "account data is malformed",
            SecurityError::InvalidPda => "account is not the expected PDA",
            SecurityError::NonCanonicalBump => "bump seed is not the canonical bump",
            SecurityError::AlreadyInitialized => "account is already initialized",
            SecurityError::NotInitialized => "account is not initialized",
            SecurityError::InvalidFeeBps => "fee basis points above 10000 (100%)",
            SecurityError::ArithmeticOverflow => "arithmetic overflow",
            SecurityError::ArithmeticUnderflow => "arithmetic underflow",
            SecurityError::InvalidProgramId => "program ID does not match the expected program",
        };
        f.write_str(message)
    }
}

impl std::error::Error for SecurityError {}

/// Convenience alias used by every secure implementation in this crate.
pub type Result<T> = std::result::Result<T, SecurityError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_variant_has_a_distinct_display_message() {
        let variants = [
            SecurityError::MissingSigner,
            SecurityError::InvalidAuthority,
            SecurityError::InvalidOwner,
            SecurityError::InvalidDiscriminator,
            SecurityError::InvalidDataLength,
            SecurityError::MalformedData,
            SecurityError::InvalidPda,
            SecurityError::NonCanonicalBump,
            SecurityError::AlreadyInitialized,
            SecurityError::NotInitialized,
            SecurityError::InvalidFeeBps,
            SecurityError::ArithmeticOverflow,
            SecurityError::ArithmeticUnderflow,
            SecurityError::InvalidProgramId,
        ];
        let mut messages: Vec<String> = variants.iter().map(ToString::to_string).collect();
        assert!(messages.iter().all(|m| !m.is_empty()));
        messages.sort();
        messages.dedup();
        assert_eq!(
            messages.len(),
            variants.len(),
            "each variant must explain itself distinctly"
        );
        // Usable through the standard error trait, e.g. boxed in handlers.
        let boxed: Box<dyn std::error::Error> = Box::new(SecurityError::NotInitialized);
        assert_eq!(boxed.to_string(), "account is not initialized");
    }

    #[test]
    fn account_view_builders_set_only_their_own_field() {
        let key = Pubkey::new_from_array([1u8; 32]);
        let owner = Pubkey::new_from_array([2u8; 32]);
        let account = AccountView::new(key, owner)
            .signer()
            .writable()
            .with_lamports(1_000_000)
            .with_data(vec![9, 8, 7]);
        assert_eq!(account.key, key);
        assert_eq!(account.owner, owner);
        assert!(account.is_signer);
        assert!(account.is_writable);
        assert_eq!(account.lamports, 1_000_000);
        assert_eq!(account.data, vec![9, 8, 7]);

        let bare = AccountView::new(key, owner);
        assert!(!bare.is_signer && !bare.is_writable);
        assert_eq!(bare.lamports, 0);
        assert!(bare.data.is_empty());
    }
}
