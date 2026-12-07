{-# LANGUAGE TemplateHaskell #-}

module Test.Crypto.Age.Internal.MlKem768X25519.Kem
  ( tests
  ) where

import Crypto.Age.Internal.MlKem768X25519.Kem
  ( KemSharedSecret
  , bytesToKemCiphertext
  , bytesToKemDecapKey
  , bytesToKemEncapKey
  , bytesToKemRandomness
  , ciphertextSize
  , decap
  , decapKeySize
  , encapKeySize
  , encapWith
  , kemCiphertextToBytes
  , kemDecapToEncap
  , kemEncapKeyToBytes
  , kemSharedSecretToBytes
  , randomnessSize
  )
import qualified Data.ByteArray as BA
import Data.ByteString ( ByteString )
import qualified Data.ByteString as BS
import Hedgehog
  ( Gen
  , Group (..)
  , Property
  , PropertyT
  , checkParallel
  , discover
  , evalEither
  , evalMaybe
  , forAll
  , property
  , withTests
  , (===)
  )
import qualified Hedgehog.Gen as Gen
import qualified Hedgehog.Range as Range
import Prelude
import Test.Crypto.Age.Internal.MlKem768X25519.Kem.Gen
  ( genRandomnessBytes, genSeed )
import Test.Crypto.Age.Internal.MlKem768X25519.Kem.Vectors
  ( KatVector (..), loadKatVectors )

tests :: IO Bool
tests = do
  kats <- loadKatVectors
  resultGenerative <- checkParallel $$(discover)
  resultKnownAnswer <- checkParallel (knownAnswerVectorGroup kats)
  pure (resultGenerative && resultKnownAnswer)

------------------------------------------------------------------------------
-- Properties
------------------------------------------------------------------------------

-- | Test that a shared secret established by 'encapWith' is recovered by
-- 'decap'.
prop_roundTrip_encapDecap :: Property
prop_roundTrip_encapDecap = property $ do
  seed <- forAll genSeed
  randomnessBytes <- forAll genRandomnessBytes
  dk <- evalMaybe (bytesToKemDecapKey (BA.convert seed))
  randomness <- evalMaybe (bytesToKemRandomness (BA.convert randomnessBytes))
  let encapKey = kemDecapToEncap dk
  (ssEncap, ct) <- evalEither (encapWith randomness encapKey)
  ssDecap <- evalEither (decap dk ct)
  sharedSecretBytes ssDecap === sharedSecretBytes ssEncap

-- | Test that 'encapWith' is deterministic in its 'KemRandomness'.
prop_encapWith_deterministic :: Property
prop_encapWith_deterministic = property $ do
  seed <- forAll genSeed
  randomnessBytes <- forAll genRandomnessBytes
  dk <- evalMaybe (bytesToKemDecapKey (BA.convert seed))
  randomness <- evalMaybe (bytesToKemRandomness (BA.convert randomnessBytes))
  let encapKey = kemDecapToEncap dk
  (ss1, ct1) <- evalEither (encapWith randomness encapKey)
  (ss2, ct2) <- evalEither (encapWith randomness encapKey)
  kemCiphertextToBytes ct1 === kemCiphertextToBytes ct2
  sharedSecretBytes ss1 === sharedSecretBytes ss2

-- | Test that 'bytesToKemEncapKey' round-trips a valid encapsulation key.
prop_bytesToKemEncapKey_roundTrip :: Property
prop_bytesToKemEncapKey_roundTrip = property $ do
  seed <- forAll genSeed
  dk <- evalMaybe (bytesToKemDecapKey (BA.convert seed))
  let encapKeyBs = kemEncapKeyToBytes (kemDecapToEncap dk)
  encapKey <- evalMaybe (bytesToKemEncapKey encapKeyBs)
  kemEncapKeyToBytes encapKey === encapKeyBs

-- | Test that 'bytesToKemEncapKey' rejects byte strings that are not
-- 'encapKeySize' bytes.
prop_bytesToKemEncapKey_rejectsWrongSize :: Property
prop_bytesToKemEncapKey_rejectsWrongSize = property $ do
  bs <- forAll (Gen.filter ((/= encapKeySize) . BS.length) (genBytesAround encapKeySize))
  bytesToKemEncapKey bs === Nothing

-- | Test that 'bytesToKemEncapKey' rejects a size-valid byte string whose
-- ML-KEM-768 component is malformed.
prop_bytesToKemEncapKey_rejectsMalformed :: Property
prop_bytesToKemEncapKey_rejectsMalformed = withTests 1 . property $
  -- 0xff coefficients exceed the ML-KEM-768 modulus, so validation rejects them.
  bytesToKemEncapKey (BS.replicate encapKeySize 0xff) === Nothing

-- | Test that 'bytesToKemCiphertext' only returns 'Just' when given
-- 'ciphertextSize' bytes.
prop_bytesToKemCiphertext_size :: Property
prop_bytesToKemCiphertext_size = property $ do
  bs <- forAll (genBytesAround ciphertextSize)
  isJustIff (bytesToKemCiphertext bs) (BS.length bs == ciphertextSize)

-- | Test that 'bytesToKemDecapKey' only returns 'Just' when given
-- 'decapKeySize' bytes.
prop_bytesToKemDecapKey_size :: Property
prop_bytesToKemDecapKey_size = property $ do
  bs <- forAll (genBytesAround decapKeySize)
  isJustIff (bytesToKemDecapKey (BA.convert bs)) (BS.length bs == decapKeySize)

-- | Test that 'bytesToKemRandomness' only returns 'Just' when given
-- 'randomnessSize' bytes.
prop_bytesToKemRandomness_size :: Property
prop_bytesToKemRandomness_size = property $ do
  bs <- forAll (genBytesAround randomnessSize)
  isJustIff
    (bytesToKemRandomness (BA.convert bs))
    (BS.length bs == randomnessSize)

-- | Test the hybrid KEM against the X-Wing known-answer vectors.
knownAnswerVectorGroup :: [KatVector] -> Group
knownAnswerVectorGroup kats =
  Group
    "Test.Crypto.Age.Internal.MlKem768X25519.Kem (known-answer vectors)"
    [("prop_knownAnswerVectors", withTests 1 . property $ mapM_ checkVector kats)]
  where
    checkVector KatVector{kvSeed, kvEseed, kvPk, kvCt, kvSs} = do
      dk <- evalMaybe (bytesToKemDecapKey (BA.convert kvSeed))
      encapKey <- evalMaybe (bytesToKemEncapKey kvPk)
      randomness <- evalMaybe (bytesToKemRandomness (BA.convert kvEseed))

      -- Deriving the encapsulation key from the seed matches the vector.
      kemEncapKeyToBytes (kemDecapToEncap dk) === kvPk

      -- Encapsulating with the vector's randomness matches its ciphertext and
      -- shared secret.
      (ssEncap, ct) <- evalEither (encapWith randomness encapKey)
      kemCiphertextToBytes ct === kvCt
      sharedSecretBytes ssEncap === kvSs

      -- Decapsulating the vector's ciphertext recovers the shared secret.
      ctParsed <- evalMaybe (bytesToKemCiphertext kvCt)
      ssDecap <- evalEither (decap dk ctParsed)
      sharedSecretBytes ssDecap === kvSs

------------------------------------------------------------------------------
-- Helpers
------------------------------------------------------------------------------

sharedSecretBytes :: KemSharedSecret -> ByteString
sharedSecretBytes = BA.convert . kemSharedSecretToBytes

genBytesAround :: Int -> Gen ByteString
genBytesAround n = do
  len <- Gen.int (Range.constant (max 0 (n - 3)) (n + 3))
  Gen.bytes (Range.singleton len)

isJustIff :: Monad m => Maybe a -> Bool -> PropertyT m ()
isJustIff mb expected = isJust mb === expected
  where
    isJust Nothing = False
    isJust (Just _) = True
