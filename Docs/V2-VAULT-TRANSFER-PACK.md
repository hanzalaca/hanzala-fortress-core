# v2 Vault Transfer Pack (`.hzpack`) and Vault Integrity Check

Status: core only. The app screens (export, import, "check vault integrity") come in a later change.
Owner's design approval: 2026-12-25 (free for everyone; optional monthly backup reminder; `.hzpack` extension, file named by date only).

## Purpose

Move a whole v2 vault to another device, or keep it as a backup, as **one file**, without
decrypting or re-encrypting anything. The same file opens on iPhone, Mac and Android.

## What the pack carries

- `vault.hanzala` (the access envelope with both slots), byte for byte;
- every file in `objects/` whose name is 64 lowercase hex characters, byte for byte,
  **whichever access path owns it**: visible files, concealed files, metadata anchors,
  recovery anchors and cover objects alike.

Nothing else: no timestamps, permissions, owner, extended attributes, folder name or
staging leftovers (`.hanzala-*.tmp`). A folder holding `index.hanzala` (v1) is refused.

Because every object is copied without asking who owns it, the pack keeps the concealed
vault and its deniability exactly as on disk: it shows the same object count and total
size as the `objects/` folder already does, and nothing more.

## Layout

All integers are big-endian.

| Part | Bytes | Value |
| --- | --- | --- |
| magic | 8 | `HZPACK01` |
| version | 4 | `1` |
| entry count | 4 | 1 to 1 000 000 |
| entries | … | see below, sorted by path bytes, strictly ascending |
| trailer magic | 8 | `HZPEND01` |
| pack digest | 32 | SHA-256 of every byte from the magic to the end of the last entry |

Each entry:

| Part | Bytes | Value |
| --- | --- | --- |
| path length | 2 | 1 to 255 |
| path | n | UTF-8: `vault.hanzala` or `objects/<64 lowercase hex>` |
| size | 8 | at most 1 048 576 for the envelope, 16 777 264 for an object |
| digest | 32 | SHA-256 of the content |
| content | size | the file, byte for byte |

The file ends right after the pack digest. Exactly one `vault.hanzala` entry is required.
Strict ordering rules out duplicate paths; the path rules rule out `..`, absolute paths
and any name outside the vault format. The same vault always gives the same pack, in
Python, Swift and Kotlin (checked against `Tests/HanzalaomatorCoreTests/Fixtures/v2-format-vectors/vault.hzpack`).

## Export

1. The vault is unlocked and idle (no import, removal or password change running).
2. The app runs the integrity check (below) and tells the user about any damaged file.
3. The pack is written to a new file only (`O_EXCL`, mode 0600) and forced to disk.
   On any failure the half-written file is removed; an existing file is never touched.
4. Before export the app warns when the password is weak: anyone holding the file can
   guess passwords offline, at the Argon2id cost stored in each slot.

## Import

1. **Structural check, no password:** the whole pack is read once; every path, size,
   order, entry digest, the trailer and the end of file must check out. Nothing is written.
2. **Second read, writing:** into a new staging folder `.hanzala-transfer-stage-<UUID>`
   next to the destination. Every file is created new and forced to disk. Every check of
   step 1 is repeated, so a pack changed between the two reads is still refused.
3. **Publish:** the staging folder is renamed to the destination, which must not exist
   (`RENAME_EXCL` on Apple platforms). Java has no rename-without-replace, so Android
   creates the destination folder new (failing if anything is there), moves `objects/`
   in, and moves `vault.hanzala` in last. Nothing ever overwrites an existing vault.
4. **Unlock and full integrity check** with the vault's own password.
5. The app suggests deleting the pack from wherever the user put it.

## Integrity check

`V2VaultSessionLifecycle.verifyVaultIntegrity()` (Swift) and
`V2VaultReader.OpenedVault.verifyIntegrity()` (Kotlin) check every entry of the unlocked
access path: the AEAD tag of its object, and for a chunked file every chunk and the
whole-file SHA-256 (the existing `verifyEntryIntegrity` / `verifyWholeFile`). Plaintext is
never written anywhere and is wiped after use. A damaged entry is reported by its ID; the
check carries on with the others. Only the unlocked access path is checked, and the
report says nothing about whether any other access path exists. The app therefore says "all files of
this vault are intact", never that the whole folder is, and an import shows "checked"
only after the copy is unlocked and this check has passed.

## What the digests do and do not do

The SHA-256 digests detect a damaged, truncated or mixed-up file before anything is
written. They are **not** an authenticity check: anyone can rebuild a pack with fresh
digests. Authenticity comes from the XChaCha20-Poly1305 tag on every object, checked by
the integrity check after unlock. Removing objects from a pack is only detected for the
access path that is unlocked; this is inherent to deniability and the same as on disk.

## Not changed

The v2 vault format, Argon2id parameters, slot order (visible 0, concealed 1) and the
password rule that accepts a payload only in its role's slot. The Android app still has
no network permission: the pack moves through the system file picker only.

## Still required

The independent human security audit, before any claim that the vault (or a pack of it)
is safe for at-risk journalists.
