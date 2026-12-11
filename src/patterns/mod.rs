//! One module per vulnerability pattern.
//!
//! Every module follows the same shape so patterns are easy to compare:
//!
//! 1. module docs — what the bug is, why it happens, the Anchor fix;
//! 2. `vulnerable_*` — the check that is missing, and the attack it allows;
//! 3. `secure_*` — the same operation with the check performed;
//! 4. tests — the attack succeeding on the vulnerable version, being
//!    rejected by the secure version, and legitimate input still working.

pub mod arbitrary_cpi;
pub mod cpi_privilege_escalation;
pub mod integer_overflow;
pub mod missing_owner;
pub mod missing_signer;
pub mod pda_bump;
pub mod reinitialization;
