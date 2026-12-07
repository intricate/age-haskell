{-# LANGUAGE ScopedTypeVariables #-}

-- | Single-shot HPKE base mode over the ML-KEM-768 + X25519 hybrid KEM.
--
-- This is the exact [HPKE](https://www.rfc-editor.org/rfc/rfc9180) path age's
-- [@mlkem768x25519@ recipient](https://c2sp.org/age@v1.1.0) uses to wrap a file
-- key: base mode, a single sealed message, with the suite fixed to the hybrid
-- KEM, @HKDF-SHA256@, and @ChaCha20-Poly1305@. This is a low-level building
-- block for the age @mlkem768x25519@ recipient; to encrypt or decrypt, use
-- "Crypto.Age".
--
-- This is an internal module. Its API may change in any release.
module Crypto.Age.Internal.MlKem768X25519.Hpke
  ( -- * Errors
    HpkeError (..)

    -- * Seal
  , sealBase
  , sealBaseWith

    -- * Open
  , openBase

    -- * Sizes
  , sealedFileKeySize
  ) where

import Crypto.Age.Internal.MlKem768X25519.Kem
  ( KemCiphertext
  , KemDecapKey
  , KemEncapKey
  , KemError
  , KemRandomness
  , decap
  , encapWith
  , generateKemRandomness
  , kemSharedSecretToBytes
  )
import qualified Crypto.Cipher.ChaChaPoly1305 as ChaCha20Poly1305
import qualified Crypto.Error as Crypto
import Crypto.Hash ( SHA256 )
import qualified Crypto.KDF.HKDF as HKDF
import qualified Crypto.MAC.Poly1305 as Poly1305
import Data.Bifunctor ( first )
import Data.ByteArray ( ScrubbedBytes )
import qualified Data.ByteArray as BA
import Data.ByteString ( ByteString )
import qualified Data.ByteString as BS
import Prelude

-- | Size in bytes of a sealed age file key (16-byte file key plus the 16-byte
-- @Poly1305@ authentication tag).
sealedFileKeySize :: Int
sealedFileKeySize = 32

-- | Size in bytes of a @ChaCha20-Poly1305@ authentication tag.
authTagSize :: Int
authTagSize = 16

-- | Size in bytes of a @ChaCha20-Poly1305@ key.
chaChaKeySize :: Int
chaChaKeySize = 32

-- | Size in bytes of a @ChaCha20-Poly1305@ nonce.
chaChaNonceSize :: Int
chaChaNonceSize = 12

-------------------------------------------------------------------------------
-- Suite
-------------------------------------------------------------------------------

-- | HPKE @suite_id@ for @MLKEM768-X25519@ / @HKDF-SHA256@ / @ChaCha20-Poly1305@.
suiteId :: ByteString
suiteId = "HPKE" <> i2osp2 0x647a <> i2osp2 0x0001 <> i2osp2 0x0003

-- | HPKE label prefix.
hpkeV1 :: ByteString
hpkeV1 = "HPKE-v1"

-- | Encode a non-negative 'Int' as a 2-byte big-endian integer (@I2OSP(n, 2)@).
i2osp2 :: Int -> ByteString
i2osp2 n = BS.pack [fromIntegral (n `div` 256), fromIntegral (n `mod` 256)]

-- | @LabeledExtract@ from the HPKE key schedule.
labeledExtract ::
  BA.ByteArrayAccess salt =>
  salt ->
  ByteString ->
  ByteString ->
  HKDF.PRK SHA256
labeledExtract salt label ikm =
  HKDF.extract salt (hpkeV1 <> suiteId <> label <> ikm)

-- | @LabeledExpand@ from the HPKE key schedule.
labeledExpand ::
  BA.ByteArray out =>
  HKDF.PRK SHA256 ->
  ByteString ->
  ByteString ->
  Int ->
  out
labeledExpand prk label info l =
  HKDF.expand prk (i2osp2 l <> hpkeV1 <> suiteId <> label <> info) l

-- | Derive the @ChaCha20-Poly1305@ key and base nonce for a shared secret.
--
-- This is the HPKE base-mode key schedule with an empty PSK. The sequence
-- number is always @0@, so the message nonce is the base nonce.
keySchedule :: ScrubbedBytes -> ByteString -> (ScrubbedBytes, ByteString)
keySchedule sharedSecret info = (key, baseNonce)
  where
    pskIdHash :: ByteString
    pskIdHash = BA.convert (labeledExtract BS.empty "psk_id_hash" BS.empty)

    infoHash :: ByteString
    infoHash = BA.convert (labeledExtract BS.empty "info_hash" info)

    keyScheduleContext :: ByteString
    keyScheduleContext = BS.singleton 0x00 <> pskIdHash <> infoHash

    secret :: HKDF.PRK SHA256
    secret = labeledExtract sharedSecret "secret" BS.empty

    key :: ScrubbedBytes
    key = labeledExpand secret "key" keyScheduleContext chaChaKeySize

    baseNonce :: ByteString
    baseNonce = labeledExpand secret "base_nonce" keyScheduleContext chaChaNonceSize

-------------------------------------------------------------------------------
-- AEAD
-------------------------------------------------------------------------------

-- | @ChaCha20-Poly1305@ seal, returning the ciphertext followed by the tag.
aeadSeal :: ScrubbedBytes -> ByteString -> ByteString -> ByteString -> ByteString
aeadSeal key nonce aad plaintext = ciphertext <> BA.convert tag
  where
    st0 = ChaCha20Poly1305.initialize (mkKey key) (mkNonce nonce)
    st1 = ChaCha20Poly1305.finalizeAAD (ChaCha20Poly1305.appendAAD aad st0)
    (ciphertext, st2) = ChaCha20Poly1305.encrypt plaintext st1
    tag = ChaCha20Poly1305.finalize st2

-- | @ChaCha20-Poly1305@ open of a ciphertext followed by its tag.
--
-- Returns 'HpkeOpenAuthError' if the tag does not verify, including when the
-- input is too short to contain a tag.
aeadOpen ::
  ScrubbedBytes ->
  ByteString ->
  ByteString ->
  ByteString ->
  Either HpkeError ByteString
aeadOpen key nonce aad ciphertextAndTag = do
  let ciphertext = BS.dropEnd authTagSize ciphertextAndTag
      actualTagBs = BS.takeEnd authTagSize ciphertextAndTag
  actualTag <-
    first (const HpkeOpenAuthError) (Crypto.eitherCryptoError (Poly1305.authTag actualTagBs))

  let st0 = ChaCha20Poly1305.initialize (mkKey key) (mkNonce nonce)
      st1 = ChaCha20Poly1305.finalizeAAD (ChaCha20Poly1305.appendAAD aad st0)
      (plaintext, st2) = ChaCha20Poly1305.decrypt ciphertext st1
      expectedTag = ChaCha20Poly1305.finalize st2

  if expectedTag == actualTag
    then Right plaintext
    else Left HpkeOpenAuthError

-- | Construct a @ChaCha20-Poly1305@ key.
--
-- The input is always 'chaChaKeySize' bytes, so this does not fail.
mkKey :: ScrubbedBytes -> ChaCha20Poly1305.Key
mkKey = Crypto.throwCryptoError . ChaCha20Poly1305.key

-- | Construct a @ChaCha20-Poly1305@ nonce.
--
-- The input is always 'chaChaNonceSize' bytes, so this does not fail.
mkNonce :: ByteString -> ChaCha20Poly1305.Nonce
mkNonce = Crypto.throwCryptoError . ChaCha20Poly1305.nonce12

-------------------------------------------------------------------------------
-- Seal and open
-------------------------------------------------------------------------------

-- | Error sealing or opening an HPKE message.
data HpkeError
  = -- | Error from the hybrid KEM.
    HpkeKemError !KemError
  | -- | AEAD authentication failed while opening.
    HpkeOpenAuthError
  deriving stock (Show, Eq)

-- | Seal a message to a 'KemEncapKey' using the operating system's CSPRNG.
sealBase ::
  -- | Recipient encapsulation key.
  KemEncapKey ->
  -- | Info.
  ByteString ->
  -- | Additional authenticated data.
  ByteString ->
  -- | Plaintext.
  ByteString ->
  IO (Either HpkeError (KemCiphertext, ByteString))
sealBase encapKey info aad plaintext = do
  randomness <- generateKemRandomness
  pure (sealBaseWith randomness encapKey info aad plaintext)

-- | Seal a message to a 'KemEncapKey' using the provided 'KemRandomness'.
sealBaseWith ::
  -- | KEM encapsulation randomness.
  KemRandomness ->
  -- | Recipient encapsulation key.
  KemEncapKey ->
  -- | Info.
  ByteString ->
  -- | Additional authenticated data.
  ByteString ->
  -- | Plaintext.
  ByteString ->
  Either HpkeError (KemCiphertext, ByteString)
sealBaseWith randomness encapKey info aad plaintext = do
  (sharedSecret, enc) <- first HpkeKemError (encapWith randomness encapKey)
  let (key, nonce) = keySchedule (kemSharedSecretToBytes sharedSecret) info
  pure (enc, aeadSeal key nonce aad plaintext)

-- | Open a message sealed to the 'KemDecapKey'.
openBase ::
  -- | Recipient decapsulation key.
  KemDecapKey ->
  -- | Info.
  ByteString ->
  -- | Additional authenticated data.
  ByteString ->
  -- | Encapsulated key.
  KemCiphertext ->
  -- | Ciphertext.
  ByteString ->
  Either HpkeError ByteString
openBase decapKey info aad enc ciphertext = do
  sharedSecret <- first HpkeKemError (decap decapKey enc)
  let (key, nonce) = keySchedule (kemSharedSecretToBytes sharedSecret) info
  aeadOpen key nonce aad ciphertext
