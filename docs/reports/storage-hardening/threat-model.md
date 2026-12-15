# Threat model — storage hardening

Status: **internal code review; not an independent cryptographic audit**.

## Assets and trust boundaries

Assets include encrypted payloads and indexes, password-wrapped DEK slots, committed transaction history, plaintext written during restore/viewing, and data during compaction/migration/rotation. Keeper assumes the local OS, process, Go cryptographic primitives, and filesystem permission model are not compromised. Another process may truncate, reorder, replace, or modify a container. Cooperating Keeper processes use a collection lock; arbitrary local writers can still deny service or replace files. There is no trusted external monotonic state.

## Protections implemented

- AES-256-GCM protects encrypted indexes, payload records, and password-wrapped DEKs. New nonces come from `crypto/rand`; tests cover format handling but do not prove nonce uniqueness for all time.
- Newly written headers use PBKDF2-HMAC-SHA256 with 250,000 rounds, a per-container random salt, and a recorded bounded iteration count. Parsers reject counts outside 10,000–2,000,000. Argon2id is not implemented; no KDF migration was justified without a measured and versioned compatibility contract.
- The wrapped DEK separates password-derived KEK from payload DEK. Password change rewraps the same DEK; DEK rotation re-encrypts active payloads.
- Authenticated index records and commit-chain sequence/link checks detect tampering in the authenticated history. `Service.Verify` decrypts every live payload and checks its SHA-256; ordinary index opening does not scan every payload.
- Parser limits include a 16 MiB encrypted index bound and a 100,000-entry limit. Range validation and incomplete-accounting checks fail closed for compaction.
- Temporary plaintext preview directories use private permissions, unique names, exclusive file creation, owner/age/prefix checks, symlink checks, and a nonblocking per-session lease. Native viewer processes inherit the lease where supported; another Keeper instance skips an active lease. Startup cleanup targets only the application's reserved directory prefixes.
- Operation temporary files use restrictive permissions and path-specific names. Collection-open cleanup runs under the collection lock and unlinks only regular non-symlink files belonging to that collection.

## Known limitations and residual risks

- Key-slot generation is outside the slot AEAD AAD. Changing it cannot forge a slot, but can change selection among valid slots, cause denial of service, or affect recovery ordering. Password change now refuses generation overflow. A versioned format should authenticate generation and selection metadata; changing this in place would break compatibility.
- The footer seal is a truncated SHA-256 checksum, not a MAC. It is not the cryptographic authentication boundary; encrypted index AEAD and commit-link validation provide that boundary.
- There is no rollback protection without a trusted external state source. A valid older copy remains a valid older copy.
- The CLI accepts secrets in `key=value` arguments, which may expose them through shell history or process inspection. The CLI interface has not been redesigned in this change.
- Password changes do not re-encrypt payloads. Deleted ciphertext may remain in backups, APFS snapshots, copy-on-write blocks, or SSD wear-leveling areas. Compaction reclaims current-file space but is not secure erase. DEK rotation only re-encrypts active data in the newly published file; it cannot erase old copies or keys retained in backups/snapshots/open sessions.
- Preview plaintext is removed after viewing or on later startup cleanup, but the filesystem/SSD may retain physical blocks. The app does not promise secure erasure.
- Keys remain in process memory for an opened session. Go does not provide a guarantee that every key copy is zeroized.
- Process-exit tests are not power-loss, filesystem journal, controller-cache, or media-failure tests. Windows directory sync is unavailable in this implementation.

## Crypto erasure decision

Per-object or per-group keys could make logical deletion destroy a smaller key instead of rewriting all active data. That design interacts with deduplication, multiple live references, historical indexes, open sessions, backups, snapshots, and old container copies. See ADR 0003. The current format keeps one DEK per container; no per-object key scheme is implemented.

## Out of scope

Protection from a compromised OS/running process, independent certification, hardware-backed key custody, guaranteed deletion from snapshots or SSD media, and availability against hostile filesystem behavior are outside this change. Do not describe this internal assessment as an independent audit or claim cryptographic erasure or rollback protection.
