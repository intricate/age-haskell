{-# LANGUAGE TemplateHaskell #-}

module Test.Crypto.Age.Recipient.Stanza
  ( tests
  ) where

import Crypto.Age.Header ( Stanza (..), stanzaBuilder, stanzaParser )
import Crypto.Age.Identity
  ( Identity (IdentityXWing)
  , XWingIdentity
  , bytesToXWingIdentity
  , toXWingRecipient
  )
import Crypto.Age.Identity.Stanza ( unwrapStanzas, unwrapXWingStanza )
import Crypto.Age.Internal.MlKem768X25519.Hpke ( sealedFileKeySize )
import Crypto.Age.Internal.MlKem768X25519.Kem
  ( bytesToKemCiphertext, bytesToKemRandomness, ciphertextSize )
import Crypto.Age.Key ( bytesToFileKey, fileKeyToBytes )
import Crypto.Age.Recipient.Stanza
  ( XWingRecipientStanza (..)
  , fromXWingRecipientStanza
  , toXWingRecipientStanza
  , wrapFileKeyForXWingRecipient
  )
import Data.Attoparsec.ByteString ( parseOnly )
import qualified Data.ByteArray as BA
import Data.ByteString ( ByteString )
import qualified Data.ByteString as BS
import Data.ByteString.Builder ( Builder, toLazyByteString )
import Data.Either ( isLeft )
import qualified Data.List.NonEmpty as NE
import Data.Maybe ( fromMaybe )
import Hedgehog
  ( Gen
  , Property
  , assert
  , checkParallel
  , discover
  , evalEither
  , evalMaybe
  , forAll
  , property
  , tripping
  , (===)
  )
import qualified Hedgehog.Gen as Gen
import qualified Hedgehog.Range as Range
import Prelude
import Test.Crypto.Age.Identity.Gen ( genXWingIdentity )
import Test.Golden ( goldenTestWithEncoderAndDecoder )

tests :: IO Bool
tests = checkParallel $$(discover)

------------------------------------------------------------------------------
-- Properties
------------------------------------------------------------------------------

-- | Test that 'fromXWingRecipientStanza' and 'toXWingRecipientStanza' round
-- trip.
prop_roundTrip_toFromXWingStanza :: Property
prop_roundTrip_toFromXWingStanza = property $ do
  stanza <- forAll genXWingRecipientStanza
  tripping
    stanza
    fromXWingRecipientStanza
    toXWingRecipientStanza

-- | Test that 'toXWingRecipientStanza' rejects malformed stanzas.
prop_toXWingRecipientStanza_rejectsMalformed :: Property
prop_toXWingRecipientStanza_rejectsMalformed = property $ do
  stanza <- forAll genMalformedXWingStanza
  assert (isLeft (toXWingRecipientStanza stanza))

-- | Test that wrapping a file key for an X-Wing recipient and unwrapping it
-- with the corresponding identity recovers the file key.
prop_roundTrip_wrapUnwrapXWing :: Property
prop_roundTrip_wrapUnwrapXWing = property $ do
  identity <- forAll genXWingIdentity
  randomnessBytes <- forAll (Gen.bytes (Range.singleton 64))
  randomness <- evalMaybe (bytesToKemRandomness (BA.convert randomnessBytes))
  fileKeyBytes <- forAll (Gen.bytes (Range.singleton 16))
  fileKey <- evalMaybe (bytesToFileKey (BA.convert fileKeyBytes))

  stanza <-
    evalEither
      (wrapFileKeyForXWingRecipient randomness (toXWingRecipient identity) fileKey)
  recovered <-
    evalEither (unwrapXWingStanza identity (fromXWingRecipientStanza stanza))
  (BA.convert (fileKeyToBytes recovered) :: ByteString) === fileKeyBytes

-- | Test that 'unwrapStanzas' with a non-matching X-Wing identity returns
-- 'Right' 'Nothing' rather than a fatal error.
prop_unwrapStanzas_nonMatchingXWingIdentity :: Property
prop_unwrapStanzas_nonMatchingXWingIdentity = property $ do
  recipientIdentity <- forAll genXWingIdentity
  otherIdentity <- forAll genXWingIdentity
  randomnessBytes <- forAll (Gen.bytes (Range.singleton 64))
  randomness <- evalMaybe (bytesToKemRandomness (BA.convert randomnessBytes))
  fileKeyBytes <- forAll (Gen.bytes (Range.singleton 16))
  fileKey <- evalMaybe (bytesToFileKey (BA.convert fileKeyBytes))

  stanza <-
    evalEither
      (wrapFileKeyForXWingRecipient randomness (toXWingRecipient recipientIdentity) fileKey)
  let stanzas = NE.fromList [fromXWingRecipientStanza stanza]
  assert (unwrapStanzas (IdentityXWing otherIdentity) stanzas == Right Nothing)

prop_golden_mlkem768x25519Stanza :: Property
prop_golden_mlkem768x25519Stanza =
  goldenTestWithEncoderAndDecoder
    (toStrictByteString . stanzaBuilder . fromXWingRecipientStanza)
    decodeStanza
    goldenXWingRecipientStanza
    "test/golden/binary/mlkem768x25519-stanza/golden.bin"
  where
    decodeStanza :: ByteString -> Maybe XWingRecipientStanza
    decodeStanza bs = do
      stanza <- eitherToMaybe (parseOnly stanzaParser bs)
      eitherToMaybe (toXWingRecipientStanza stanza)

------------------------------------------------------------------------------
-- Generators
------------------------------------------------------------------------------

genXWingRecipientStanza :: Gen XWingRecipientStanza
genXWingRecipientStanza = do
  encBytes <- Gen.bytes (Range.singleton ciphertextSize)
  enc <-
    case bytesToKemCiphertext encBytes of
      Nothing -> fail "failed to generate a KemCiphertext"
      Just c -> pure c
  ciphertext <- Gen.bytes (Range.singleton sealedFileKeySize)
  pure XWingRecipientStanza { xwrsEnc = enc, xwrsCiphertext = ciphertext }

-- | Generate a malformed @mlkem768x25519@ stanza by corrupting a valid one.
--
-- Each variant trips a different check in 'toXWingRecipientStanza': wrong tag,
-- wrong argument count, invalid base64, wrong encapsulated key size, and wrong
-- body size.
genMalformedXWingStanza :: Gen Stanza
genMalformedXWingStanza = do
  valid <- fromXWingRecipientStanza <$> genXWingRecipientStanza
  Gen.element
    [ valid { sTag = "x25519" }
    , valid { sArgs = [] }
    , valid { sArgs = sArgs valid ++ sArgs valid }
    , valid { sArgs = ["not valid base64"] }
    , valid { sArgs = map (BS.dropEnd 2) (sArgs valid) }
    , valid { sBody = BS.drop 1 (sBody valid) }
    ]

------------------------------------------------------------------------------
-- Golden examples
------------------------------------------------------------------------------

goldenXWingRecipientStanza :: XWingRecipientStanza
goldenXWingRecipientStanza =
  case wrapFileKeyForXWingRecipient randomness (toXWingRecipient identity) fileKey of
    Left err -> error ("goldenXWingRecipientStanza: impossible: " <> show err)
    Right s -> s
  where
    identity :: XWingIdentity
    identity =
      fromMaybe (error "goldenXWingRecipientStanza: bad identity") (bytesToXWingIdentity (BA.replicate 32 0x41))

    randomness =
      fromMaybe (error "goldenXWingRecipientStanza: bad randomness") (bytesToKemRandomness (BA.replicate 64 0x42))

    fileKey =
      fromMaybe (error "goldenXWingRecipientStanza: bad file key") (bytesToFileKey (BA.replicate 16 0x43))

------------------------------------------------------------------------------
-- Helpers
------------------------------------------------------------------------------

toStrictByteString :: Builder -> ByteString
toStrictByteString = BS.toStrict . toLazyByteString

eitherToMaybe :: Either e a -> Maybe a
eitherToMaybe = either (const Nothing) Just
