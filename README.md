# Solana Security Patterns

Seven vulnerability patterns that recur in Solana program audits — each one
shown as a **vulnerable** implementation, a **secure** implementation, and
**executable tests** that prove the attack works on the first and is rejected
by the second.

By [Andriansyah](https://github.com/w2yiannn-arch) (Indonesia) — Rust and
smart-contract security research.

## Why this exists

Most Solana exploits are not exotic cryptography failures. They are missing
account-validation checks: a signature never verified, account data trusted
without checking its owner, a PDA bump taken from the caller, a CPI signed
with attacker-chosen seeds. Anchor's account constraints prevent several of
these declaratively — but only if you know which constraint maps to which
attack, and what to write by hand when you drop down to raw `AccountInfo`s.

This repository makes that mapping concrete. Every pattern module contains:

1. **The risk** — what an attacker gains, and why the bug happens.
2. **`vulnerable_*`** — the operation with one check missing.
3. **`secure_*`** — the same operation with the check performed, returning a
   specific `SecurityError` variant (e.g. `MissingSigner`,
   `NonCanonicalBump`) instead of an opaque failure.
4. **Tests** — the attack succeeding against the vulnerable version, being
   rejected by the secure version with state left untouched, and legitimate
   input still being accepted.
5. **The Anchor fix** — the constraint or type that enforces the same check
   in a production Anchor program.

## The seven patterns

| # | Pattern | Risk | Anchor fix | File |
|---|---------|------|------------|------|
| 1 | Missing signer check | Anyone passes the authority's public key and acts as them; no signature required | `Signer<'info>` + `has_one = authority` | [`src/patterns/missing_signer.rs`](src/patterns/missing_signer.rs) |
| 2 | Missing owner check | Attacker-owned account with forged bytes is trusted as your config/state | `Account<'info, T>` (owner + discriminator checked) + `has_one = admin` | [`src/patterns/missing_owner.rs`](src/patterns/missing_owner.rs) |
| 3 | PDA bump canonicalization | A non-canonical bump yields a second valid "vault" PDA for the same seeds; state splits across twins | `seeds = [...]`, `bump = vault.bump` (canonical bump stored at init) | [`src/patterns/pda_bump.rs`](src/patterns/pda_bump.rs) |
| 4 | Account reinitialization | Calling `initialize` again overwrites authority/balance of a funded account | `init` (not `init_if_needed` without an explicit guard) | [`src/patterns/reinitialization.rs`](src/patterns/reinitialization.rs) |
| 5 | Integer overflow | Unchecked `+`/`-`/`*` wraps when built without overflow checks (balances reset, underflow mints value, fees vanish); with the Anchor template's `overflow-checks = true` it panics/aborts instead — neither is a typed error | `checked_add` / `checked_sub` / `checked_mul` (typed, recoverable error), `u128` intermediates | [`src/patterns/integer_overflow.rs`](src/patterns/integer_overflow.rs) |
| 6 | CPI privilege escalation | Caller-controlled signer seeds make your program sign for the victim's PDA (confused deputy) | Seeds built in-handler from the authenticated signer + stored bump; `CpiContext::new_with_signer` | [`src/patterns/cpi_privilege_escalation.rs`](src/patterns/cpi_privilege_escalation.rs) |
| 7 | Arbitrary CPI | The "token program" account is the attacker's program, receiving your accounts and PDA signer privilege | `Program<'info, Token>` / `Program<'info, System>` (program ID pinned) | [`src/patterns/arbitrary_cpi.rs`](src/patterns/arbitrary_cpi.rs) |

## Running the tests

Requirements: a stable Rust toolchain with Cargo. No validator, Anchor CLI,
or network access to a cluster is needed — the validation logic is modelled
directly (see *Design* below), and PDA derivation uses the real
`solana-pubkey` crate.

```bash
cargo test
```

Expected result: **39 tests passed, 0 failed**. Every pattern contributes
tests in both directions — for example, the PDA module derives a real
non-canonical twin vault with `create_program_address`, shows the vulnerable
validator accepting it, and shows the secure validator rejecting it with
`NonCanonicalBump` while accepting the canonical PDA from
`find_program_address`.

## Design

This is an educational, host-testable Rust crate — not a deployed Solana
program. The decision of whether an instruction is safe is plain Rust over
account metadata, so that metadata is modelled explicitly:

- `AccountView` mirrors the `AccountInfo` fields validation actually
  inspects (`key`, `owner`, `is_signer`, `is_writable`, `lamports`, `data`).
- `SecurityError` gives each failed check a distinct, named rejection.
- PDA and CPI patterns use genuine derivation from
  [`solana-pubkey`](https://crates.io/crates/solana-pubkey)
  (`find_program_address` / `create_program_address`, including the real
  ed25519 off-curve check), and the arbitrary-CPI pattern pins the real SPL
  Token program ID.
- The Anchor snippets in the module documentation are illustrative text
  showing the production constraint for each check; they are not compiled,
  so read them as sketches, not drop-in code. The crate's own code
  compiles, and its pattern logic — plus the `SecurityError` display and
  `AccountView` builder plumbing — is exercised by the tests. That is not
  a claim that every line or branch is covered.

Modelling the checks this way keeps the whole suite runnable with a single
`cargo test` on any machine, and forces each check to be written out in full
— which is the point: these are exactly the lines Anchor's constraints
generate for you, and exactly the lines you must not forget without them.

## Project structure

```text
solana-security-patterns/
├── .gitignore
├── Cargo.toml
├── Cargo.lock
├── README.md
├── LICENSE
└── src/
    ├── lib.rs                     # AccountView, SecurityError, crate docs
    └── patterns/
        ├── mod.rs
        ├── missing_signer.rs      # 1. Missing signer check
        ├── missing_owner.rs       # 2. Missing owner check
        ├── pda_bump.rs            # 3. PDA bump canonicalization
        ├── reinitialization.rs    # 4. Account reinitialization
        ├── integer_overflow.rs    # 5. Integer overflow
        ├── cpi_privilege_escalation.rs  # 6. CPI privilege escalation
        └── arbitrary_cpi.rs       # 7. Arbitrary CPI
```

## Disclaimer

Educational material only. Every `vulnerable_*` function is intentionally
insecure and exists so the tests can demonstrate the attack — **never copy a
`vulnerable_*` function into a real program**, and do not treat the
`secure_*` functions as a complete production implementation: real programs
additionally need full account, rent, and instruction handling, and an
independent audit before holding user funds. All examples are generic and
were written for this repository; they do not reproduce any audited
protocol's code or findings.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Andriansyah.
