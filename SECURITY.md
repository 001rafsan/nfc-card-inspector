# Security Policy — `nfc-card-inspector`

## Authorized Diagnostic Scope

This skill and its companion helper scripts (`scripts/decode_nfc.py`, `scripts/enhance_card_photo.py`) are strictly designed for:
- Authorized hardware/card diagnostics and tag inventory
- NDEF payload debugging and mobile/reader SDK development
- Educational ISO/IEC 14443, ISO 15693, and RF antenna coil inspection

**Prohibited Use:** Never use this skill to assist with unauthorized card cloning, credential harvesting, or bypassing physical or logical access controls.

---

## Data & Credential Hygiene

1. **No Raw Dumps in Git:** `.gitignore` blocks `.dump`, `.mfd`, `.eml`, `.bin`, `.nfc`, `.env*`, and private keys. Never force-add real credential dumps or personal card images.
2. **No Local Path Leakage:** Instructions and scripts avoid hardcoded local OS user paths.
3. **CI Security Gate:** Every push and PR runs automated secret-pattern checks and functional script verification via `.github/workflows/security-and-test.yml`.

## Reporting Vulnerabilities

Report any security issues privately via GitHub Security Advisories (`Security` -> `Report a vulnerability`).
