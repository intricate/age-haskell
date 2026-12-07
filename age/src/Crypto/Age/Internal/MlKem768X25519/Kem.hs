{-# LANGUAGE DataKinds #-}
{-# LANGUAGE PatternSynonyms #-}
{-# LANGUAGE ScopedTypeVariables #-}

-- | ML-KEM-768 + X25519 hybrid KEM.
--
-- This is the KEM underlying age's
-- [@mlkem768x25519@ recipient](https://c2sp.org/age@v1.1.0). It is the
-- @ML-KEM-768 + X25519@ instance of the @QSF@ (CG) hybrid construction from
-- @draft-irtf-cfrg-hybrid-kems@, also known as X-Wing. This is a low-level
-- building block for "Crypto.Age.Internal.MlKem768X25519.Hpke"; to encrypt or
-- decrypt, use "Crypto.Age".
--
-- This is an internal module. Its API may change in any release.
module Crypto.Age.Internal.MlKem768X25519.Kem
  ( -- * Encapsulation key
    KemEncapKey (KemEncapKey)
  , bytesToKemEncapKey
  , kemEncapKeyToBytes

    -- * Decapsulation key
  , KemDecapKey (KemDecapKey)
  , bytesToKemDecapKey
  , kemDecapKeyToBytes

    -- * Ciphertext
  , KemCiphertext (KemCiphertext)
  , bytesToKemCiphertext
  , kemCiphertextToBytes

    -- * Shared secret
  , KemSharedSecret (KemSharedSecret)
  , kemSharedSecretToBytes

    -- * Randomness
  , KemRandomness
  , bytesToKemRandomness
  , generateKemRandomness

    -- * Key generation
  , generateKemKeyPair
  , kemDecapToEncap

    -- * Encapsulation and decapsulation
  , KemError (..)
  , encap
  , encapWith
  , decap

    -- * Sizes
  , encapKeySize
  , decapKeySize
  , ciphertextSize
  , randomnessSize
  ) where

import Control.Monad ( when )
import Crypto.Hash ( Digest, SHA3_256, SHAKE256, hash )
import Crypto.PubKey.MLKEM
  ( MLKEM768, ciphertext, encapsulationKey, keyPairFromSeed )
import Crypto.KEM
  ( DecapsulationKey, EncapsulationKey, decapsulate, encapsulateWith )
import qualified Crypto.Error as Crypto
import qualified Crypto.PubKey.Curve25519 as Curve25519
import qualified Crypto.Random as Crypto
import Data.ByteArray ( ScrubbedBytes )
import qualified Data.ByteArray as BA
import Data.ByteString ( ByteString )
import qualified Data.ByteString as BS
import Data.Proxy ( Proxy (..) )
import Prelude

-- | Proxy pinning crypton's ML-KEM operations to the 768 parameter set.
mlKem768 :: Proxy MLKEM768
mlKem768 = Proxy

-------------------------------------------------------------------------------
-- Sizes
-------------------------------------------------------------------------------

-- | Size in bytes of a 'KemEncapKey' (ML-KEM-768 encapsulation key plus an
-- X25519 public key).
encapKeySize :: Int
encapKeySize = 1216

-- | Size in bytes of a 'KemDecapKey'.
decapKeySize :: Int
decapKeySize = 32

-- | Size in bytes of a 'KemCiphertext' (ML-KEM-768 ciphertext plus an X25519
-- public key).
ciphertextSize :: Int
ciphertextSize = 1120

-- | Size in bytes of the 'KemRandomness' consumed by 'encapWith'.
randomnessSize :: Int
randomnessSize = 64

-- | Size of the ML-KEM-768 encapsulation key prefix of a 'KemEncapKey'.
mlKemEncapKeySize :: Int
mlKemEncapKeySize = 1184

-- | Size of the ML-KEM-768 ciphertext prefix of a 'KemCiphertext'.
mlKemCiphertextSize :: Int
mlKemCiphertextSize = 1088

-- | Size of the ML-KEM-768 key-generation seed that the X-Wing seed expands to.
mlKemSeedSize :: Int
mlKemSeedSize = 64

-------------------------------------------------------------------------------
-- Encapsulation key
-------------------------------------------------------------------------------

-- | Hybrid KEM encapsulation key (the recipient's public key).
newtype KemEncapKey = MkKemEncapKey
  { unKemEncapKey :: ByteString }
  deriving newtype (Eq, Show)

pattern KemEncapKey :: ByteString -> KemEncapKey
pattern KemEncapKey bs <- MkKemEncapKey bs

{-# COMPLETE KemEncapKey #-}

-- | Construct a 'KemEncapKey' from bytes.
--
-- 'Nothing' is returned if the byte string is not 'encapKeySize' bytes or its
-- ML-KEM-768 component is not a valid encapsulation key.
bytesToKemEncapKey :: ByteString -> Maybe KemEncapKey
bytesToKemEncapKey bs
  | BS.length bs == encapKeySize
  , Crypto.CryptoPassed _ <- mlKemEncapKeyRes = Just (MkKemEncapKey bs)
  | otherwise = Nothing
  where
    mlKemEncapKeyRes :: Crypto.CryptoFailable (EncapsulationKey MLKEM768)
    mlKemEncapKeyRes = encapsulationKey (BS.take mlKemEncapKeySize bs)

-- | Get the raw bytes associated with a 'KemEncapKey'.
kemEncapKeyToBytes :: KemEncapKey -> ByteString
kemEncapKeyToBytes = unKemEncapKey

-------------------------------------------------------------------------------
-- Decapsulation key
-------------------------------------------------------------------------------

-- | Hybrid KEM decapsulation key (the identity's secret seed).
--
-- Note that this type's 'Eq' instance performs a constant-time equality check.
newtype KemDecapKey = MkKemDecapKey
  { unKemDecapKey :: ScrubbedBytes }
  deriving newtype (Eq, Show)

pattern KemDecapKey :: ScrubbedBytes -> KemDecapKey
pattern KemDecapKey bs <- MkKemDecapKey bs

{-# COMPLETE KemDecapKey #-}

-- | Construct a 'KemDecapKey' from a seed.
--
-- 'Nothing' is returned if the byte string does not have a length of
-- 'decapKeySize'.
bytesToKemDecapKey :: ScrubbedBytes -> Maybe KemDecapKey
bytesToKemDecapKey bs
  | BA.length bs == decapKeySize = Just (MkKemDecapKey bs)
  | otherwise = Nothing

-- | Get the raw seed bytes associated with a 'KemDecapKey'.
kemDecapKeyToBytes :: KemDecapKey -> ScrubbedBytes
kemDecapKeyToBytes = unKemDecapKey

-------------------------------------------------------------------------------
-- Ciphertext
-------------------------------------------------------------------------------

-- | Hybrid KEM ciphertext (the HPKE encapsulated key).
newtype KemCiphertext = MkKemCiphertext
  { unKemCiphertext :: ByteString }
  deriving newtype (Eq, Show)

pattern KemCiphertext :: ByteString -> KemCiphertext
pattern KemCiphertext bs <- MkKemCiphertext bs

{-# COMPLETE KemCiphertext #-}

-- | Construct a 'KemCiphertext' from bytes.
--
-- 'Nothing' is returned if the byte string does not have a length of
-- 'ciphertextSize'.
bytesToKemCiphertext :: ByteString -> Maybe KemCiphertext
bytesToKemCiphertext bs
  | BS.length bs == ciphertextSize = Just (MkKemCiphertext bs)
  | otherwise = Nothing

-- | Get the raw bytes associated with a 'KemCiphertext'.
kemCiphertextToBytes :: KemCiphertext -> ByteString
kemCiphertextToBytes = unKemCiphertext

-------------------------------------------------------------------------------
-- Shared secret
-------------------------------------------------------------------------------

-- | Hybrid KEM shared secret.
--
-- Note that this type's 'Eq' instance performs a constant-time equality check.
newtype KemSharedSecret = MkKemSharedSecret
  { unKemSharedSecret :: ScrubbedBytes }
  deriving newtype (Eq)

pattern KemSharedSecret :: ScrubbedBytes -> KemSharedSecret
pattern KemSharedSecret bs <- MkKemSharedSecret bs

{-# COMPLETE KemSharedSecret #-}

-- | Get the raw bytes associated with a 'KemSharedSecret'.
kemSharedSecretToBytes :: KemSharedSecret -> ScrubbedBytes
kemSharedSecretToBytes = unKemSharedSecret

-------------------------------------------------------------------------------
-- Randomness
-------------------------------------------------------------------------------

-- | Randomness consumed by a single 'encapWith'.
--
-- This is the ML-KEM-768 encapsulation coins followed by the X25519 ephemeral
-- secret.
newtype KemRandomness = MkKemRandomness ScrubbedBytes
  deriving newtype (Show, Eq)

-- | Construct a 'KemRandomness' from bytes.
--
-- 'Nothing' is returned if the byte string does not have a length of
-- 'randomnessSize'.
bytesToKemRandomness :: ScrubbedBytes -> Maybe KemRandomness
bytesToKemRandomness bs
  | BA.length bs == randomnessSize = Just (MkKemRandomness bs)
  | otherwise = Nothing

-- | Randomly generate a 'KemRandomness' from the operating system's CSPRNG.
generateKemRandomness :: IO KemRandomness
generateKemRandomness = MkKemRandomness <$> Crypto.getRandomBytes randomnessSize

-------------------------------------------------------------------------------
-- Key generation
-------------------------------------------------------------------------------

-- | Randomly generate a hybrid KEM key pair from the operating system's
-- CSPRNG.
generateKemKeyPair :: IO (KemDecapKey, KemEncapKey)
generateKemKeyPair = do
  seed <- Crypto.getRandomBytes decapKeySize
  let dk = MkKemDecapKey seed
  pure (dk, kemDecapToEncap dk)

-- | Derive the 'KemEncapKey' that corresponds to a 'KemDecapKey'.
kemDecapToEncap :: KemDecapKey -> KemEncapKey
kemDecapToEncap dk =
  MkKemEncapKey (mlKemEncapKeyBs <> BA.convert x25519Pk)
  where
    ExpandedDecapKey{edkMlKemEncapKey = mlKemEncapKeyBs, edkX25519Secret} =
      expandDecapKey dk
    x25519Pk = Curve25519.toPublic edkX25519Secret

-- | Components derived from a 'KemDecapKey' seed.
data ExpandedDecapKey = ExpandedDecapKey
  { edkMlKemEncapKey :: !ByteString
  , edkMlKemDecapKey :: !(DecapsulationKey MLKEM768)
  , edkX25519Secret :: !Curve25519.SecretKey
  }

-- | Expand a decapsulation-key seed into its ML-KEM-768 and X25519 components.
--
-- The 32-byte seed is expanded with SHAKE256 to 96 bytes. The first 64 bytes
-- are the ML-KEM-768 key-generation seed; the last 32 are the X25519 secret.
expandDecapKey :: KemDecapKey -> ExpandedDecapKey
expandDecapKey (MkKemDecapKey seed) =
  ExpandedDecapKey
    { edkMlKemEncapKey = BA.convert mlKemEncapKey
    , edkMlKemDecapKey = mlKemDecapKey
    , edkX25519Secret = x25519Secret
    }
  where
    expanded :: ScrubbedBytes
    expanded = BA.convert (hash seed :: Digest (SHAKE256 768))

    mlKemSeed :: ScrubbedBytes
    mlKemSeed = BA.take mlKemSeedSize expanded

    x25519Bs :: ScrubbedBytes
    x25519Bs = BA.drop mlKemSeedSize expanded

    (mlKemEncapKey, mlKemDecapKey) =
      Crypto.throwCryptoError (keyPairFromSeed mlKem768 mlKemSeed)

    x25519Secret :: Curve25519.SecretKey
    x25519Secret = Crypto.throwCryptoError (Curve25519.secretKey x25519Bs)

-------------------------------------------------------------------------------
-- Encapsulation and decapsulation
-------------------------------------------------------------------------------

-- | Error encapsulating to or decapsulating with a hybrid KEM key.
data KemError
  = -- | ML-KEM-768 ciphertext is malformed.
    KemInvalidCiphertextError
  | -- | X25519 Diffie-Hellman shared secret is the disallowed all-zero value.
    KemAllZeroSharedSecretError
  deriving stock (Show, Eq)

-- | X-Wing combiner label (@\\.//^\\@).
xWingLabel :: ByteString
xWingLabel = BS.pack [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]

-- | Combine the ML-KEM and X25519 shared secrets into the hybrid shared secret.
--
-- @ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ label)@
combineSharedSecrets ::
  -- | ML-KEM-768 shared secret.
  ScrubbedBytes ->
  -- | X25519 shared secret.
  Curve25519.DhSecret ->
  -- | X25519 ciphertext (ephemeral public key).
  Curve25519.PublicKey ->
  -- | Recipient's X25519 public key.
  ByteString ->
  KemSharedSecret
combineSharedSecrets ssM ssX ctX pkX =
  MkKemSharedSecret (BA.convert (hash input :: Digest SHA3_256))
  where
    input :: ScrubbedBytes
    input =
      BA.concat
        [ ssM
        , BA.convert ssX
        , BA.convert ctX
        , BA.convert pkX
        , BA.convert xWingLabel
        ]

-- | Encapsulate to a 'KemEncapKey' using the operating system's CSPRNG.
encap :: KemEncapKey -> IO (Either KemError (KemSharedSecret, KemCiphertext))
encap encapKey = do
  randomness <- generateKemRandomness
  pure (encapWith randomness encapKey)

-- | Encapsulate to a 'KemEncapKey' using the provided 'KemRandomness'.
encapWith ::
  KemRandomness ->
  KemEncapKey ->
  Either KemError (KemSharedSecret, KemCiphertext)
encapWith (MkKemRandomness randomness) (MkKemEncapKey encapKeyBs) = do
  -- The ML-KEM encapsulation key was validated when the 'KemEncapKey' was
  -- constructed, so these reconstructions cannot fail.
  let (mlKemEncapKeyBs, x25519PkBs) = BS.splitAt mlKemEncapKeySize encapKeyBs
      mlKemCoins = BA.take decapKeySize randomness
      x25519SecretBs = BA.drop decapKeySize randomness
      mlKemEncapKey :: EncapsulationKey MLKEM768
      mlKemEncapKey = Crypto.throwCryptoError (encapsulationKey mlKemEncapKeyBs)
      x25519Secret = Crypto.throwCryptoError (Curve25519.secretKey x25519SecretBs)
      x25519Pk = Crypto.throwCryptoError (Curve25519.publicKey x25519PkBs)
      (mlKemCt, ssM) =
        Crypto.throwCryptoError (encapsulateWith mlKem768 mlKemEncapKey mlKemCoins)
      x25519Ct = Curve25519.toPublic x25519Secret
      ssX = Curve25519.dh x25519Pk x25519Secret

  when (ssX == zeroDhSecret) (Left KemAllZeroSharedSecretError)

  let ss = combineSharedSecrets (BA.convert ssM) ssX x25519Ct x25519PkBs
      ctBs = BA.convert mlKemCt <> BA.convert x25519Ct

  pure (ss, MkKemCiphertext ctBs)

-- | Decapsulate a 'KemCiphertext' with a 'KemDecapKey'.
--
-- ML-KEM-768 uses implicit rejection, so this does not fail on a ciphertext
-- that was not produced for this key. It returns an unrelated shared secret,
-- and the caller's AEAD step rejects it.
decap :: KemDecapKey -> KemCiphertext -> Either KemError KemSharedSecret
decap dk (MkKemCiphertext ctBs) = do
  let ExpandedDecapKey{edkMlKemDecapKey, edkX25519Secret} = expandDecapKey dk
      (mlKemCtBs, x25519CtBs) = BS.splitAt mlKemCiphertextSize ctBs
      x25519Pk = Curve25519.toPublic edkX25519Secret

  mlKemCt <- cryptoFailableToEither KemInvalidCiphertextError (ciphertext mlKemCtBs)
  let x25519Ct = Crypto.throwCryptoError (Curve25519.publicKey x25519CtBs)

  ssM <-
    cryptoFailableToEither
      KemInvalidCiphertextError
      (decapsulate mlKem768 edkMlKemDecapKey mlKemCt)

  let ssX = Curve25519.dh x25519Ct edkX25519Secret
  when (ssX == zeroDhSecret) (Left KemAllZeroSharedSecretError)
  pure (combineSharedSecrets (BA.convert ssM) ssX x25519Ct (BA.convert x25519Pk))

-------------------------------------------------------------------------------
-- Helpers
-------------------------------------------------------------------------------

-- | Convert a 'Crypto.CryptoFailable' to 'Either', using the given 'KemError'
-- on failure.
cryptoFailableToEither :: KemError -> Crypto.CryptoFailable a -> Either KemError a
cryptoFailableToEither err = maybe (Left err) Right . Crypto.maybeCryptoError

-- | The all-zero X25519 Diffie-Hellman shared secret, produced by a low-order
-- or identity public key.
--
-- age disallows this non-contributory shared secret, so 'encap' and 'decap'
-- reject it. Base X-Wing decapsulation never fails, so the check is an age
-- requirement rather than part of the KEM (draft-connolly-cfrg-xwing-kem#39).
zeroDhSecret :: Curve25519.DhSecret
zeroDhSecret =
  Crypto.throwCryptoError (Curve25519.dhSecret (BA.replicate 32 0x00 :: ScrubbedBytes))
