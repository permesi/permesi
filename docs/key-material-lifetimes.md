# Authentication Key Material in Memory

This page records which authentication keys a `permesi` process holds in plain form, which code owns them, how long each copy lives and whether it is wiped when dropped. It covers the OPAQUE server seed, the MFA recovery pepper and the TOTP keys. It describes the current code and proposes hardening; the proposals are not implemented yet.

## What Wiping Can And Cannot Do

Every replica needs these keys to answer logins, so each holds them for as long as it runs. Someone who can read the memory of a running process, as root on the node or as the same user with debugging rights, gets them whatever the code does. Wiping helps with the copies that outlive their use: freed heap memory that is later written to a core dump or swap, or exposed by a memory-safety bug.

The keys come from OpenBao over its authenticated transport at startup and are never written to PostgreSQL, logs or errors. PostgreSQL holds the TOTP data keys only as OpenBao Transit ciphertext.

## Ownership And Lifetime

| Material | Owner | Lives until | Wiped on drop |
| --- | --- | --- | --- |
| OPAQUE seed as read from OpenBao | `ConfigSecrets::opaque_server_seed`, `[u8; 32]`, a local of the server start function | The server stops | No |
| OPAQUE seed kept for key derivation | `OpaqueState::storage_seed`, `SecretBox<[u8; 32]>` | The server stops | Yes |
| OPAQUE server setup (OPRF seed and key pair) | `OpaqueState::server_setup` | The server stops | Its key types wipe themselves in `opaque-ke` |
| OPAQUE exchange key and signup binding key | Derived for each operation in `Zeroizing<[u8; 32]>` | The operation ends | The array yes; the copy inside the cipher no |
| WebAuthn exchange key | `ExchangeStore::key`, `SecretBox<[u8; 32]>`, one per store | The server stops | The box yes; the copy inside each cipher no |
| Rate-limit subject key | `SubjectKey([u8; 32])`, cloned where it is used | The server stops | No |
| MFA recovery pepper as read from OpenBao | `ConfigSecrets::mfa_recovery_pepper`, `Vec<u8>` | The server stops | No |
| MFA recovery pepper in use | `MfaConfig::recovery_pepper`, `Arc<[u8]>` | The server stops | No |
| MFA recovery pepper on the blocking pool | A `Vec<u8>` for each batch created or code checked | The hash work ends | No |
| TOTP data keys | `DekManager::cache`, `HashMap<Uuid, Vec<u8>>`, shared by clones of the manager | The server stops | No |
| TOTP data key in use | A `Vec<u8>` returned by `get_dek` for each enrollment or check | The operation ends | No, nor the copy inside the cipher |
| One user's TOTP secret | A `Vec<u8>` moved into the `totp-rs` value | The enrollment or check ends | No |

Three details follow from the table:

- The OpenBao response is parsed into a `serde_json::Value`, so the base64 form of each key also exists in the response buffer, the parsed value and the decoded `Vec<u8>`. These copies are freed after startup without being wiped.
- The TOTP cache is filled once. A data key that is retired in PostgreSQL stays in the memory of running replicas until they restart, so restart every replica after retiring one.
- `chacha20poly1305` and `totp-rs` wipe their key fields only with their `zeroize` Cargo feature, which this workspace does not enable. `rand_chacha`, which expands the seed once at startup, has no such feature. `sha2` and `secrecy` do wipe theirs.

## Proposed Hardening

In order of value for effort:

1. **Enable the `zeroize` feature of `chacha20poly1305` and `totp-rs`.** Two lines in `services/permesi/Cargo.toml` cover the per-request copies inside every cipher and TOTP value.
2. **Hold every long-lived key in one wiping owner.** Make both `ConfigSecrets` fields, `SubjectKey`, the pepper and the cached TOTP data keys `SecretBox` or `Zeroizing` values, and drop `ConfigSecrets` once startup has derived what it needs. The type also keeps a key out of a future `Debug` implementation.
3. **Share keys instead of copying them.** Return an `Arc` from `get_dek` and pass the pepper to the blocking pool as the existing `Arc`, which removes one plain copy from every TOTP check and recovery attempt.
4. **Decode key responses into wiping types.** Deserialize the OpenBao key and decrypt responses into a typed structure whose strings are `Zeroizing`, instead of a general JSON value.
5. **Turn off core dumps where the process runs.** Set `LimitCORE=0` in the systemd unit, or a node policy that discards dumps on Kubernetes, and keep swap off or encrypted. This is the only item that also protects keys still in use from ending up in a file.

Locking key pages in memory is not proposed: it does not cover stack and library copies. `opaque-ke` can use a private key held in a hardware module or a remote signer, but Permesi derives that key from the seed in the process, and the OPRF seed would stay there. That is a separate design, not a hardening step.

Replacing the exchange keys without touching the permanent OPAQUE setup is tracked in [#53](https://github.com/permesi/permesi/issues/53). Rotation of the seed itself and its consequences are described in [Authentication Admission & Operations](authentication-operations.md).

Report a suspected key exposure privately, as described in [SECURITY.md](../.github/SECURITY.md).
