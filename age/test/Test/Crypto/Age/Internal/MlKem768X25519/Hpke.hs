{-# LANGUAGE TemplateHaskell #-}

module Test.Crypto.Age.Internal.MlKem768X25519.Hpke
  ( tests
  ) where

import Crypto.Age.Internal.MlKem768X25519.Hpke
  ( HpkeError (..), openBase, sealBaseWith )
import Crypto.Age.Internal.MlKem768X25519.Kem
  ( KemDecapKey
  , KemEncapKey
  , KemRandomness
  , bytesToKemDecapKey
  , bytesToKemRandomness
  , kemDecapToEncap
  )
import qualified Data.ByteArray as BA
import Data.ByteString ( ByteString )
import qualified Data.ByteString as BS
import Hedgehog
  ( Gen
  , Property
  , PropertyT
  , checkParallel
  , discover
  , evalEither
  , evalMaybe
  , forAll
  , property
  , (===)
  )
import qualified Hedgehog.Gen as Gen
import qualified Hedgehog.Range as Range
import Prelude
import Test.Crypto.Age.Internal.MlKem768X25519.Kem.Gen
  ( genRandomnessBytes, genSeed )

tests :: IO Bool
tests = checkParallel $$(discover)

------------------------------------------------------------------------------
-- Properties
------------------------------------------------------------------------------

-- | Test that 'openBase' recovers a plaintext sealed by 'sealBaseWith'.
prop_roundTrip_sealOpen :: Property
prop_roundTrip_sealOpen = property $ do
  (dk, encapKey) <- forAllKeyPair
  randomness <- forAllRandomness
  info <- forAll genInfo
  aad <- forAll genAad
  plaintext <- forAll genPlaintext

  (enc, ciphertext) <-
    evalEither (sealBaseWith randomness encapKey info aad plaintext)
  BS.length ciphertext === BS.length plaintext + 16

  opened <- evalEither (openBase dk info aad enc ciphertext)
  opened === plaintext

-- | Test that 'openBase' rejects a tampered ciphertext.
prop_openBase_rejectsTamperedCiphertext :: Property
prop_openBase_rejectsTamperedCiphertext = property $ do
  (dk, encapKey) <- forAllKeyPair
  randomness <- forAllRandomness
  info <- forAll genInfo
  aad <- forAll genAad
  plaintext <- forAll genPlaintext

  (enc, ciphertext) <-
    evalEither (sealBaseWith randomness encapKey info aad plaintext)
  idx <- forAll (Gen.int (Range.constant 0 (BS.length ciphertext - 1)))
  openBase dk info aad enc (tamperByte idx ciphertext) === Left HpkeOpenAuthError

-- | Test that 'openBase' rejects a truncated ciphertext.
prop_openBase_rejectsTruncatedCiphertext :: Property
prop_openBase_rejectsTruncatedCiphertext = property $ do
  (dk, encapKey) <- forAllKeyPair
  randomness <- forAllRandomness
  info <- forAll genInfo
  aad <- forAll genAad
  plaintext <- forAll genPlaintext

  (enc, ciphertext) <-
    evalEither (sealBaseWith randomness encapKey info aad plaintext)
  n <- forAll (Gen.int (Range.constant 0 (BS.length ciphertext - 1)))
  openBase dk info aad enc (BS.take n ciphertext) === Left HpkeOpenAuthError

-- | Test that 'openBase' rejects an encapsulated key sealed to another
-- identity.
prop_openBase_rejectsWrongIdentity :: Property
prop_openBase_rejectsWrongIdentity = property $ do
  seed <- forAll genSeed
  otherDk <- evalMaybe (bytesToKemDecapKey (BA.convert (tamperByte 0 seed)))
  encapKey <- evalMaybe (fmap kemDecapToEncap (bytesToKemDecapKey (BA.convert seed)))
  randomness <- forAllRandomness
  info <- forAll genInfo
  aad <- forAll genAad
  plaintext <- forAll genPlaintext

  (enc, ciphertext) <-
    evalEither (sealBaseWith randomness encapKey info aad plaintext)
  openBase otherDk info aad enc ciphertext === Left HpkeOpenAuthError

-- | Test that 'openBase' rejects a different info than was sealed.
prop_openBase_rejectsWrongInfo :: Property
prop_openBase_rejectsWrongInfo = property $ do
  (dk, encapKey) <- forAllKeyPair
  randomness <- forAllRandomness
  info <- forAll genInfo
  aad <- forAll genAad
  plaintext <- forAll genPlaintext

  (enc, ciphertext) <-
    evalEither (sealBaseWith randomness encapKey info aad plaintext)
  openBase dk (info <> "x") aad enc ciphertext === Left HpkeOpenAuthError

-- | Test that 'openBase' rejects a different AAD than was sealed.
prop_openBase_rejectsWrongAad :: Property
prop_openBase_rejectsWrongAad = property $ do
  (dk, encapKey) <- forAllKeyPair
  randomness <- forAllRandomness
  info <- forAll genInfo
  aad <- forAll genAad
  plaintext <- forAll genPlaintext

  (enc, ciphertext) <-
    evalEither (sealBaseWith randomness encapKey info aad plaintext)
  openBase dk info (aad <> "x") enc ciphertext === Left HpkeOpenAuthError

------------------------------------------------------------------------------
-- Helpers
------------------------------------------------------------------------------

forAllKeyPair :: PropertyT IO (KemDecapKey, KemEncapKey)
forAllKeyPair = do
  seed <- forAll genSeed
  dk <- evalMaybe (bytesToKemDecapKey (BA.convert seed))
  pure (dk, kemDecapToEncap dk)

forAllRandomness :: PropertyT IO KemRandomness
forAllRandomness = do
  bs <- forAll genRandomnessBytes
  evalMaybe (bytesToKemRandomness (BA.convert bs))

genInfo :: Gen ByteString
genInfo = Gen.bytes (Range.linear 0 64)

genAad :: Gen ByteString
genAad = Gen.bytes (Range.linear 0 64)

genPlaintext :: Gen ByteString
genPlaintext = Gen.bytes (Range.linear 0 128)

-- | Change the byte at the given index to a different value.
tamperByte :: Int -> ByteString -> ByteString
tamperByte idx bs = prefix <> BS.cons (255 - BS.head rest) (BS.drop 1 rest)
  where
    (prefix, rest) = BS.splitAt idx bs
