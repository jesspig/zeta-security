# Platform differences: credential backends

One public interface (`CredentialStore`), three system-API
backends. Differences are absorbed in the implementation layer;
none of them changes the public header (risk R-01).

| Aspect | Windows (DPAPI) | Linux (kernel keyring) | macOS (Keychain) |
| --- | --- | --- | --- |
| Storage | One encrypted blob file per key under the configured storage directory (default: `%LOCALAPPDATA%\\zeta-security\\credentials`) | Session keyring in kernel memory (`add_key`/`keyctl` syscalls, `user` key type) | Generic-password item, service `zeta-security`, account is the key |
| File name / lookup | SHA-256 hex of the key bytes plus `.dpapi`; lookup is by file name | Lookup by key description in the session keyring | Lookup by service plus account |
| Binding | Blob is protected with the key bytes as DPAPI entropy; unprotect requires the same key | Keyring perms belong to the owning user/session | Item ACL belongs to the signed-in user |
| Persistence | Persists across sessions and reboots for the same user profile | Lives for the session keyring lifetime; not designed as durable storage | Persists in the login keychain |
| Overwrite | File is replaced atomically enough for a single writer (`trunc`) | `add_key` with the same description replaces payload | `SecItemAdd` duplicate falls back to `SecItemUpdate` |
| Missing key | Absent blob file | `ENOKEY` from search | `errSecItemNotFound` |
| Corrupt data | Unprotect failure after the blob exists maps to `kCorrupt` | Kernel validates payloads; read failures map to `kBackendUnavailable` | Unreadable item data maps to `kCorrupt`/`kBackendUnavailable` |
| Key encoding | Any bytes up to the common 256-byte bound (hashed for the file name) | Description bytes up to the common bound | Account must be valid UTF-8; other byte keys are `kInvalidArgument` |

Linux and macOS payloads carry a one-byte storage marker prefix
(marker plus value bytes) so that empty values are storable:
the kernel rejects zero-length user-key payloads and some
Keychain versions reject zero-length item data. Decoding strips
the marker; a payload without it is corrupt. The Windows DPAPI
backend stores the value bytes directly (zero-length plaintext
is accepted there) and needs no marker.

Value length: one unified bound on every platform
(`kMaxCredentialValueBytes`, 32765 bytes), enforced by the
common layer before any backend runs. On Linux the stored
payload is marker plus value (at most 32766 encoded bytes),
kept below the kernel user-key payload limit with margin;
that encoded-length constraint sets the shared ceiling.
Windows and macOS apply the same bound even though their
backends could store more.

Scope correspondence: this store models OS-backed byte
storage only. Placeholder binding/resolution, issuance
checks (binding and TTL), rotation/revocation/status
lifecycles and credential-bearing request header rewriting
are application-layer semantics built on top of
put/get/erase; they have no counterpart in this primitive
and must be provided by the consuming application.

Common contract on every platform: empty or over-bound keys are
`kInvalidArgument` before any backend call; missing keys are
`kNotFound`; backend failure is `kBackendUnavailable` with only
a numeric native code. Error text never carries key or value
bytes on any platform.

Local verification status: the Windows DPAPI path is built and
tested locally. The Linux and macOS backends are compiled only
behind their platform guards in CI; treat them as unverified
until the three-platform matrix is green.
