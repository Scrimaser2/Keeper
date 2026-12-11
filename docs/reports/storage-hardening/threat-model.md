# Threat model — storage hardening

Status: **initial internal engineering assessment; not an independent cryptographic audit**.

## Assets

- Encrypted container payloads and index metadata.
- Password-wrapped data-encryption key (DEK) slots.
- The last confirmed transaction and its commit chain.
- Plaintext created for restore or native viewing.
- User data during compaction, migration, password change, and key rotation.

## Trust boundaries and assumptions

- The user controls the local device, application process, password, and filesystem permissions.
- AES-256-GCM and Go's `crypto/rand` implementation are trusted; password derivation is the existing PBKDF2 implementation and parameters encoded in PVLT0003.
- A hostile party may copy, truncate, reorder, or modify container bytes while Keeper is closed.
- Processes using Keeper cooperate with the collection lock. A process with arbitrary write access can still replace files or deny service.
- No trusted external monotonic state exists. Therefore rollback to an older valid container or backup is outside the format's guarantees.

## Intended protections and limits

- AEAD detects ciphertext/index changes when the corresponding data is opened. Full `Service.Verify` checks live payload records and SHA-256 hashes; opening the index does not rescan all payload ciphertext.
- Commit sequence, previous-commit linkage, and authenticated index data detect many malformed or reordered commit histories. The tail seal checksum is not a MAC by itself; integrity relies on authenticated index and chain validation.
- A password change rewraps the DEK; it does not re-encrypt old payloads. Old backups and filesystem snapshots may still contain the former key slot and content.
- Compaction removes unreachable bytes from the current file but is not secure erase. APFS snapshots, copy-on-write, backups, SSD wear leveling, and open readers may retain old blocks.
- Temporary plaintext can be deleted by the application, but physical erasure is not guaranteed on modern filesystems or SSDs.
- Availability is not guaranteed against disk exhaustion, permission changes, malicious file replacement, filesystem failure, or process termination.

## Items requiring focused review

- Key-slot generation is stored outside the encrypted slot payload and is not included in the current slot AEAD AAD (`writeStreamV3KeySlot` authenticates the immutable header core). Establish the practical tampering consequence and compatibility-safe remediation before changing format or claims.
- Password change writes a higher-generation slot, syncs it, then clears the old slot. Tests must enumerate old/new password acceptance at each injected boundary; do not infer power-loss behavior from process-kill tests.
- Header fields, key-slot selection, footer seal, nonce uniqueness, parser allocation limits, CLI argument exposure, and key lifetime require a dedicated audit phase.
- No rollback protection may be claimed without an external trusted state source.

## Out of scope

- Independent certification, hardware-backed key custody, guaranteed deletion from snapshots/SSD media, protection from a compromised OS or running process, and availability under hostile filesystem behavior.
