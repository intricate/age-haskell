# ChangeLog for age

## 0.1.0.0 -- 2026-12-22

- Add `mlkem768x25519` (X-Wing) post-quantum recipient support from
  [age v1.1.0](https://c2sp.org/age@v1.1.0).
- Bump `crypton` to `>= 2.1.8 && < 2.4` and migrate from `memory` to `ram`.
  `ScrubbedBytes` in public signatures now comes from `ram`.
- `Recipients`, `Identity`, `EncryptError`, and `UnwrapStanzaError` gained
  X-Wing constructors.
- Rename `DecodeX25519RecipientInvalidSecretKeySizeError` to
  `DecodeX25519RecipientInvalidPublicKeySizeError`.
- `encodeX25519Recipient` and `encodeX25519Identity` return `Text` instead of
  `Either Bech32.EncodingError Text`. Encoding can't fail for keys of these
  sizes.
- Fix salt reuse for `scrypt` recipients. `ScryptRecipient` no longer holds a
  salt. A fresh one is generated for each encryption, as the spec requires.
- `wrapFileKeyForScryptRecipient` takes the `Salt` as its first argument. Add
  `generateSalt` to `Crypto.Age.Scrypt`.
- Add `mkScryptRecipient` and `mkScryptIdentity`, which default the work
  factor to 18 and the maximum work factor to 22, matching Go age.
- Reject empty passphrases. `Passphrase` is now built with `mkPassphrase`,
  which returns `Nothing` for empty input, matching Go age.
- Lower the maximum `scrypt` work factor from 64 to 30, matching Go age.
  Files with a larger work factor fail to parse.
- `DecryptPayloadChunkInvalidAuthenticationTagError`,
  `DecryptInvalidHeaderMacError`, `UnwrapScryptStanzaInvalidAuthenticationTagError`,
  and `UnwrapX25519StanzaInvalidAuthenticationTagError` no longer carry the
  expected and actual tag or MAC. The expected value could be used to forge
  input.
- Fix quadratic buffering in `encrypt`, `decrypt`, `encryptLazy`,
  `decryptLazy`, `sinkEncrypt`, and `sinkDecrypt`. They now scale linearly
  with file size.
- Verify the header MAC over the header bytes as read instead of a
  re-serialization of the parsed header. Add `HeaderMacInput`,
  `headerParserWithMacInput`, and `computeHeaderMacFromInput` to
  `Crypto.Age.Header`.
- Export `Passphrase`, `mkPassphrase`, `WorkFactor`, `mkWorkFactor`,
  `defaultWorkFactor`, and `defaultMaxWorkFactor` from `Crypto.Age`.
- Expose `Crypto.Age.Internal.MlKem768X25519.Kem` and
  `Crypto.Age.Internal.MlKem768X25519.Hpke`. They may change without a major
  version bump.
- Drop support for GHC 9.4. `base >= 4.18` is now required.
- Support GHC 9.14 (`base` 4.22).

## 0.0.1.0 -- 2025-09-15

- Initial pre-release.
