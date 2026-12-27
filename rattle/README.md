# Rattle Formal Verification Pilot (`nansu-broadcast`)

> **Disclaimer:** Uncompiled experimental stub following `anthropics/rattle` research-preview syntax.

## Verified Invariant Targets
- **Mod-10 OTP Invertibility**: `otp_sub_mod10(otp_add_mod10(p, k), k) == p` for all decimal digits `0..=9`.
- **Chain-Addition Closure**: Lagged Fibonacci mod-10 always produces a valid decimal digit `0..=9`.
