# ChangeLog for age

## Unreleased

### Added

- `mlkem768x25519` recipient support: the ML-KEM-768 + X25519 hybrid (X-Wing)
  post-quantum recipient from
  [age v1.1.0](https://c2sp.org/age@v1.1.0). Covers Bech32 recipient/identity
  encoding, stanza wrapping and unwrapping, and encryption and decryption
  through the existing conduit and buffered APIs.

### Changed

- Bumped the `crypton` bound to `>= 2.1.8 && < 2.4` and migrated byte-array
  types from `memory` to `ram`. `ScrubbedBytes` in public signatures now comes
  from `ram`, so callers building against `memory` need to update.
- `Recipients`, `Identity`, `EncryptError`, and `UnwrapStanzaError` gained
  X-Wing constructors. Exhaustive pattern matches on these types need a new
  case.

## 0.0.1.0 -- 2025-09-15

- Initial pre-release.
