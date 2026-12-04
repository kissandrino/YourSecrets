# YourSecrets

**YourSecrets** is a fast, open-source Android privacy launcher, app hider, and post-quantum hybrid encrypted vault built with Kotlin and Jetpack Compose (Android 10–16 / API 29–36).

---

## Core Features

- **Hybrid App-Hiding Engine**
  - **Launcher Filter (All Devices, No Root/ADB):** Minimalist home screen and searchable app drawer (`HomeActivity`) backed by a zero-plaintext cryptographic blind index (`drawer_filter.bin` storing salted `SHA-256` hashes padded with random decoy digests).
  - **OS-Level Hiding (Optional Privilege Escalation):**
    - **Shizuku:** Rootless system-wide package disabling via a Shizuku AIDL `UserService` (`cmd package disable-user`).
    - **Device Owner:** Native OS-level `DevicePolicyManager.setApplicationHidden()`.
    - **Root (`su`):** Direct system-wide package disabling with strict package-name validation.
  - **Auto-Rehide on Lock:** Apps temporarily enabled to launch from the vault are automatically re-hidden when the vault locks or the screen turns off.
  - **Protected Package Guard:** Rejects malformed/injection strings and prevents hiding critical OS packages, active keyboards (IMEs), or YourSecrets itself.

- **Hybrid Post-Quantum Encrypted Vault**
  - **Root Key Derivation:** Native C `Argon2id` (`64 MiB`, `t=3`, `p=2`) via `argon2kt` (with Bouncy Castle RFC 9106 fallback).
  - **Hybrid PQ Key Encapsulation:** **NIST FIPS 203 `ML-KEM-1024`** + **`X25519` ECDH** combined through `HKDF-SHA-512` (X-Wing / NIST SP 800-227 hybrid pattern) so vault confidentiality holds as long as *either* post-quantum or classical crypto remains secure.
  - **Encrypted Database:** Separate AES-256 `SQLCipher` Room databases for Real (`vault_r.db`) and Decoy (`vault_d.db`) profiles.
  - **Streaming File & Media Vault:** Per-file random 256-bit File Encryption Keys (FEKs) and 64 KiB chunked `AES-256-GCM` blobs (`ChunkedAeadStream`) with chunk-index and finality AAD to block truncation, reordering, and cross-file swaps.
  - **Portable `.ysvault` Backups:** Export/import encrypted archives protected either by a portable Passphrase + Hybrid PQ envelope or directly to a vault's `ML-KEM-1024 + X25519` public key.

- **Authentication, Stealth & Anti-Leak Controls**
  - **PIN / Passphrase + Class 3 Biometrics:** Hardware-backed `StrongBox` / TEE Keystore biometric wrapping of the Vault Master Key (requires primary PIN/passphrase once after reboot).
  - **Decoy / Duress PIN:** Fixed-size (8192-byte CSPRNG-padded) keyring slots support a secondary PIN that opens a plausible empty Decoy vault or shreds the Real vault first.
  - **App Disguise:** Switch launcher icon & name (`YourSecrets`, `Calculator`, `Quick Pad`) via `<activity-alias>` without resetting your Default Home Launcher role. The `Calculator` disguise is a genuine working calculator that silently unlocks the vault when your secret PIN is followed by `=`.
  - **Anti-Leak Baseline:** `FLAG_SECURE` screenshot/recents blocking, `excludeFromRecents`, `allowBackup="false"`, instant screen-off/background auto-lock, 30-second auto-clearing `EXTRA_IS_SENSITIVE` clipboard, Keystore-HMAC-authenticated brute-force exponential backoff, and configurable/manual Panic Wipe.

---

## Honest Android Sandbox Realities

Android blocks ordinary third-party apps from hiding other apps from a stock OEM launcher or Settings. Be clear on the trade-offs:

| Mode | Hides from Stock Launcher & Settings? | Stops Notifications & Background Runs? | Setup Required |
|---|---|---|---|
| **Launcher Filter** | Inside YourSecrets Home & Drawer only | No | Set YourSecrets as Default Home app |
| **Shizuku** | Yes (system-wide) | Yes | Start Shizuku via Wireless Debugging |
| **Device Owner** | Yes (system-wide) | Yes | One-time `adb shell dpm set-device-owner` |
| **Root (`su`)** | Yes (system-wide) | Yes | Rooted device (`su` grant) |

### Device Owner Setup (Optional)

On a device with no active accounts yet (or after temporarily removing accounts):

```bash
adb shell dpm set-device-owner com.yoursecrets/com.yoursecrets.hider.YourSecretsDeviceAdminReceiver
```

*(For debug builds, use `com.yoursecrets.debug/com.yoursecrets.hider.YourSecretsDeviceAdminReceiver`.)*

---

## Project Structure

- `:crypto` — Pure Kotlin/JVM cryptographic module (`ML-KEM-1024`, `X25519`, `HKDF-SHA-512`, `Argon2id`, `ChunkedAeadStream`, `VaultKeyring`, `VaultBackupArchive`) with zero Android dependencies for isolated auditing and fast JVM tests.
- `:app` — Native Jetpack Compose Android application (`HomeActivity`, `CalculatorActivity`, `VaultActivity`, SQLCipher Room DBs, `EncryptedFileStore`, `BiometricKeyManager`, `BruteForceGuard`, `PanicWiper`, and `AppHidingCoordinator`).

---

## Building & Testing

Requires **JDK 17 or 21** and Android SDK (`compileSdk = 36`, `minSdk = 29`).

```bash
# Run pure-JVM post-quantum cryptography unit tests
./gradlew :crypto:test

# Run Android app unit tests
./gradlew :app:testDebugUnitTest

# Build Debug & Release APKs
./gradlew :app:assembleDebug :app:assembleRelease
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
