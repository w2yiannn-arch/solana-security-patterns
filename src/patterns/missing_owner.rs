//! # 2. Missing owner check
//!
//! **Risk:** account data is only trustworthy if the account is owned by
//! your program. Anyone can create an account, owned by *their* program,
//! whose bytes deserialize perfectly as your `Config` — with themselves as
//! `admin`. A program that deserializes whatever account it is handed,
//! without checking `owner`, will happily obey the forged config.
//!
//! **Why it happens:** deserialization succeeding feels like validation.
//! It is not: byte layout says nothing about who wrote the bytes.
//!
//! **Anchor fix:** type state as `Account<'info, Config>`. Anchor checks
//! both the owner (must be your program) and the 8-byte discriminator
//! (must be `Config`'s) before your handler runs. The secure function
//! below performs those two checks by hand, in that order — and adds a
//! third check Anchor does not make: the data must be *exactly*
//! `CONFIG_LEN` bytes. Anchor deserializes the layout from the front of
//! the account and tolerates extra allocated space after it; this model
//! rejects trailing bytes instead. That is stricter than Anchor, and it
//! is a deliberate choice of this model, not an Anchor behavior.
//! Note the `has_one = admin` as well: `Signer<'info>` alone only proves
//! *someone* signed — without binding the signer to `config.admin`, any
//! signer could update the fee (that is pattern 1 again).
//!
//! ```text
//! #[derive(Accounts)]
//! pub struct UpdateFee<'info> {
//!     // owner + discriminator checked by Anchor; has_one binds the signer
//!     // to the admin recorded in the config
//!     #[account(mut, has_one = admin)]
//!     pub config: Account<'info, Config>,
//!     pub admin: Signer<'info>,
//! }
//! ```
//!
//! **Caveat — identity binding:** owner + discriminator prove the account
//! is *a* genuine `Config` written by your program, not that it is *the*
//! config this instruction should act on. [`load_config_secure`] does not
//! check `account.key`, so a different program-owned `Config` account
//! (e.g. one the attacker legitimately created for their own instance,
//! naming themselves admin) would pass it. A production program must
//! additionally bind the account's identity — typically
//! `seeds = [b"config"], bump = config.bump` for a singleton config PDA,
//! or an explicit address/`has_one` constraint tying it to the expected
//! instance. The function below isolates the owner/discriminator check
//! this pattern is about; it is not a complete config loader.

use crate::{AccountView, Result, SecurityError};
use solana_pubkey::Pubkey;

/// Anchor-style discriminator for the `Config` account type.
/// (In Anchor this is the first 8 bytes of `sha256("account:Config")`;
/// a fixed constant is used here so the layout is self-contained.)
pub const CONFIG_DISCRIMINATOR: [u8; 8] = *b"CONFIG\0\0";

/// Layout: discriminator (8) || admin (32) || fee_bps (u16 LE).
pub const CONFIG_LEN: usize = 8 + 32 + 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub admin: Pubkey,
    pub fee_bps: u16,
}

impl Config {
    pub fn serialize(&self) -> Vec<u8> {
        let mut data = Vec::with_capacity(CONFIG_LEN);
        data.extend_from_slice(&CONFIG_DISCRIMINATOR);
        data.extend_from_slice(self.admin.as_ref());
        data.extend_from_slice(&self.fee_bps.to_le_bytes());
        data
    }

    fn deserialize(data: &[u8]) -> Result<Self> {
        if data.len() != CONFIG_LEN {
            return Err(SecurityError::InvalidDataLength);
        }
        let mut admin_bytes = [0u8; 32];
        admin_bytes.copy_from_slice(&data[8..40]);
        Ok(Self {
            admin: Pubkey::new_from_array(admin_bytes),
            fee_bps: u16::from_le_bytes([data[40], data[41]]),
        })
    }
}

/// VULNERABLE: deserializes any account handed to it, whoever owns it.
///
/// The attacker deploys a trivial program, creates an account with
/// `Config` layout naming themselves admin, and passes that account
/// wherever the real config is expected.
pub fn load_config_vulnerable(account: &AccountView) -> Result<Config> {
    // BUG: `account.owner` (and the discriminator) are never checked.
    Config::deserialize(&account.data)
}

/// SECURE (for this pattern): owner first, then discriminator, then an
/// exact-length check, then deserialize. The owner and discriminator
/// checks are the two `Account<'info, Config>` performs; the
/// exact-length check is this model's addition and is stricter than
/// Anchor, which tolerates extra allocated space after the layout. Data
/// too short to even hold a discriminator (< 8 bytes) is reported as
/// [`SecurityError::InvalidDataLength`].
///
/// Caveat: this does **not** bind the account's identity. Any
/// program-owned `Config` account passes, including a different instance
/// than the one the instruction should act on. Production code must also
/// pin the expected address (e.g. `seeds`/`bump` for a config PDA); see
/// the module docs.
pub fn load_config_secure(account: &AccountView, program_id: &Pubkey) -> Result<Config> {
    if &account.owner != program_id {
        return Err(SecurityError::InvalidOwner);
    }
    if account.data.len() < 8 {
        // Too short to hold a discriminator at all.
        return Err(SecurityError::InvalidDataLength);
    }
    if account.data[..8] != CONFIG_DISCRIMINATOR {
        return Err(SecurityError::InvalidDiscriminator);
    }
    if account.data.len() != CONFIG_LEN {
        return Err(SecurityError::InvalidDataLength);
    }
    Config::deserialize(&account.data)
}

/// Whether `signer` is the admin named by an already-loaded config.
/// Kept separate to show the full chain: a forged config only matters
/// because downstream authorization trusts `config.admin`.
pub fn is_admin(config: &Config, signer: &AccountView) -> bool {
    signer.is_signer && signer.key == config.admin
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Pubkey, Pubkey, Pubkey) {
        let program_id = Pubkey::new_from_array([7u8; 32]);
        let real_admin = Pubkey::new_from_array([1u8; 32]);
        let attacker = Pubkey::new_from_array([2u8; 32]);
        (program_id, real_admin, attacker)
    }

    #[test]
    fn vulnerable_accepts_forged_config_owned_by_attacker() {
        let (_program_id, _real_admin, attacker) = setup();
        let attacker_program = Pubkey::new_from_array([3u8; 32]);
        let forged = AccountView::new(Pubkey::new_from_array([4u8; 32]), attacker_program)
            .with_data(
                Config {
                    admin: attacker,
                    fee_bps: 0,
                }
                .serialize(),
            );

        let config = load_config_vulnerable(&forged)
            .expect("vulnerable version trusts attacker-owned bytes");
        let attacker_signed =
            AccountView::new(attacker, Pubkey::new_from_array([9u8; 32])).signer();
        assert!(
            is_admin(&config, &attacker_signed),
            "forged config makes the attacker admin"
        );
    }

    #[test]
    fn secure_rejects_account_owned_by_another_program() {
        let (program_id, _real_admin, attacker) = setup();
        let forged = AccountView::new(
            Pubkey::new_from_array([4u8; 32]),
            Pubkey::new_from_array([3u8; 32]),
        )
        .with_data(
            Config {
                admin: attacker,
                fee_bps: 0,
            }
            .serialize(),
        );

        assert_eq!(
            load_config_secure(&forged, &program_id),
            Err(SecurityError::InvalidOwner)
        );
    }

    #[test]
    fn secure_rejects_wrong_discriminator_even_with_correct_owner() {
        let (program_id, real_admin, _attacker) = setup();
        // Owned by our program, but it is a different account type
        // (e.g. a Vault) being passed where a Config is expected.
        let mut data = Config {
            admin: real_admin,
            fee_bps: 25,
        }
        .serialize();
        data[..8].copy_from_slice(b"VAULT\0\0\0");
        let wrong_type =
            AccountView::new(Pubkey::new_from_array([5u8; 32]), program_id).with_data(data);

        assert_eq!(
            load_config_secure(&wrong_type, &program_id),
            Err(SecurityError::InvalidDiscriminator)
        );
    }

    #[test]
    fn secure_checks_discriminator_before_exact_length() {
        let (program_id, real_admin, _attacker) = setup();
        // Wrong discriminator AND wrong length: the discriminator error
        // must win, proving the order owner -> discriminator -> length.
        let mut data = Config {
            admin: real_admin,
            fee_bps: 25,
        }
        .serialize();
        data[..8].copy_from_slice(b"VAULT\0\0\0");
        data.truncate(20);
        let wrong_type_and_length =
            AccountView::new(Pubkey::new_from_array([5u8; 32]), program_id).with_data(data);

        assert_eq!(
            load_config_secure(&wrong_type_and_length, &program_id),
            Err(SecurityError::InvalidDiscriminator)
        );
    }

    #[test]
    fn secure_exact_length_rejects_trailing_bytes_and_short_data() {
        let (program_id, real_admin, _attacker) = setup();

        // Correct owner and discriminator, but one trailing byte: this
        // model's exact-length check rejects it (Anchor would tolerate
        // the extra allocated space).
        let mut data = Config {
            admin: real_admin,
            fee_bps: 25,
        }
        .serialize();
        data.push(0);
        let trailing =
            AccountView::new(Pubkey::new_from_array([5u8; 32]), program_id).with_data(data);
        assert_eq!(
            load_config_secure(&trailing, &program_id),
            Err(SecurityError::InvalidDataLength)
        );

        // Too short to hold a discriminator: a length error, not a
        // discriminator mismatch (and not a panic).
        let short = AccountView::new(Pubkey::new_from_array([5u8; 32]), program_id)
            .with_data(vec![0u8; 4]);
        assert_eq!(
            load_config_secure(&short, &program_id),
            Err(SecurityError::InvalidDataLength)
        );
    }

    #[test]
    fn secure_accepts_genuine_config() {
        let (program_id, real_admin, _attacker) = setup();
        let genuine = AccountView::new(Pubkey::new_from_array([6u8; 32]), program_id).with_data(
            Config {
                admin: real_admin,
                fee_bps: 25,
            }
            .serialize(),
        );

        let config = load_config_secure(&genuine, &program_id).expect("genuine config loads");
        assert_eq!(config.admin, real_admin);
        assert_eq!(config.fee_bps, 25);
    }
}
