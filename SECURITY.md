# Security Policy & Threat Model

## Cryptographic Specification

| Layer | Algorithm / Construction | Purpose |
|---|---|---|
| Password/PIN KDF | `Argon2id` (`m=65536 KiB`, `t=3`, `p=2`, `32B` salt) | Memory-hard resistance against GPU/ASIC brute-force |
| Hybrid Post-Quantum KEM | `ML-KEM-1024` (NIST FIPS 203) + `X25519` combined via `HKDF-SHA-512` | Post-quantum + classical key encapsulation (`YourSecrets-v1-HybridKEM-MLKEM1024-X25519`) |
| Key Wrapping & Metadata | `AES-256-GCM` (12B CSPRNG IV, 128-bit tag, explicit AAD) | Authenticated encryption of PQ private keys, keyring slots, and per-file FEKs |
| Structured Vault Storage | `SQLCipher` (`AES-256`, raw 256-bit key derived via HKDF `"ys-v1-sqlcipher"`) | Encrypted hidden-app registry, notes, and file index |
| Bulk File & Backup Streams | `ChunkedAeadStream` (64 KiB `AES-256-GCM`, `noncePrefix \|\| chunkIndex`, `fileId \|\| chunkIndex \|\| isFinal` AAD) | Constant-RAM streaming encryption immune to chunk reordering, truncation, and substitution |
| Biometric Hardware Sealing | Android Keystore `AES-256-GCM` (`AUTH_BIOMETRIC_STRONG`, StrongBox with TEE fallback, `setInvalidatedByBiometricEnrollment(true)`) | Convenience unlock of Real VMK after primary secret verification since boot |
| Locked Launcher Index | `drawer_filter.bin` (`SHA-256(installSalt \|\| pkg)` padded to >= 32 entries with CSPRNG digests) | Zero-plaintext package filtering while the vault is locked |

---

## Threat Model & Non-Goals

### Protected Against
- **Offline forensic extraction of `/data/data/com.yoursecrets`:** Keyring slots, SQLCipher DBs (`vault_r.db`, `vault_d.db`), and UUID-named file blobs (`blobs_r/`, `blobs_d/`) are encrypted at rest; `allowBackup` and cloud/D2D extraction are disabled.
- **Quantum harvest-now, decrypt-later attacks on asymmetric envelopes & backups:** Keyrings and `.ysvault` backups use NIST FIPS 203 `ML-KEM-1024` paired with `X25519`.
- **Coerced unlock:** Secondary Decoy/Duress PINs unlock an independent `VMK` and database (`vault_d.db`) or shred the Real keyring slot (`vault_header.bin`) and Real storage in milliseconds.
- **Shoulder surfing & recents leakage:** `FLAG_SECURE`, `excludeFromRecents`, instant screen-off locking, and `EXTRA_IS_SENSITIVE` auto-clearing clipboard.
- **Brute-force & counter tampering:** `bf_guard.bin` is authenticated with an Android Keystore `HmacSHA256` key; tampering triggers maximum lockout (`120s`), and exceeding the configured Panic Wipe threshold shreds the Real vault.

### Out of Scope / Device Compromises
- **Active live-memory spyware or compromised OS/root malware running *while* the vault is unlocked:** While unlocked, keys reside in app process RAM; locking the vault immediately closes the DB and zeroes key buffers via `SensitiveBytes.close()`.
- **Locked-state visibility in Android Settings (Launcher-Only Mode):** Without Shizuku, Root, or Device Owner, installed apps remain visible inside *Android Settings → Apps* and can still post OS notifications unless silenced.

---

## Reporting Vulnerabilities

Please report cryptographic, memory-handling, or privilege-escalation vulnerabilities via GitHub Security Advisories or private issue disclosure before public exploitation details are shared.
