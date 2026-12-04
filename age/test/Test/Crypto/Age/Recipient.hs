{-# LANGUAGE TemplateHaskell #-}

module Test.Crypto.Age.Recipient
  ( tests
  , goldenX25519Recipient
  ) where

import qualified Codec.Binary.Bech32 as Bech32
import Crypto.Age.Recipient
  ( DecodeXWingRecipientError (..)
  , X25519Recipient
  , XWingRecipient
  , bytesToX25519Recipient
  , bytesToXWingRecipient
  , decodeX25519Recipient
  , decodeXWingRecipient
  , encodeX25519Recipient
  , encodeXWingRecipient
  , x25519RecipientToBytes
  , xWingRecipientToBytes
  )
import qualified Data.ByteArray as BA
import qualified Data.ByteString as BS
import Data.Text ( Text )
import qualified Data.Text as T
import qualified Data.Text.Encoding as TE
import Hedgehog
  ( Property
  , assert
  , checkParallel
  , discover
  , forAll
  , property
  , tripping
  , withTests
  , (===)
  )
import Prelude
import Test.Crypto.Age.Recipient.Gen
  ( genX25519Recipient, genXWingRecipient )
import Test.Golden ( goldenTestWithEncoderAndDecoder )

tests :: IO Bool
tests = checkParallel $$(discover)

------------------------------------------------------------------------------
-- Properties
------------------------------------------------------------------------------

-- | Test that 'bytesToX25519Recipient' and 'x25519RecipientToBytes' round trip.
prop_roundTrip_x25519RecipientBytes :: Property
prop_roundTrip_x25519RecipientBytes = property $ do
  recipient <- forAll genX25519Recipient
  tripping
    recipient
    x25519RecipientToBytes
    bytesToX25519Recipient

-- | Test that 'encodeX25519Recipient' and 'decodeX25519Recipient' round trip.
prop_roundTrip_encodeDecodeX25519Recipient :: Property
prop_roundTrip_encodeDecodeX25519Recipient = property $ do
  recipient <- forAll genX25519Recipient
  tripping
    recipient
    unsafeEncodeX25519Recipient
    decodeX25519Recipient

prop_golden_x25519Recipient_bytes :: Property
prop_golden_x25519Recipient_bytes =
  goldenTestWithEncoderAndDecoder
    (BA.convert . x25519RecipientToBytes)
    (bytesToX25519Recipient . BA.convert)
    goldenX25519Recipient
    "test/golden/binary/x25519-recipient/golden.bin"

prop_golden_x25519Recipient_bech32 :: Property
prop_golden_x25519Recipient_bech32 =
  goldenTestWithEncoderAndDecoder
    (TE.encodeUtf8 . unsafeEncodeX25519Recipient)
    (decodeX25519Recipient . TE.decodeUtf8)
    goldenX25519Recipient
    "test/golden/bech32/x25519-recipient/golden.txt"

-- | Test that 'bytesToXWingRecipient' and 'xWingRecipientToBytes' round trip.
prop_roundTrip_xWingRecipientBytes :: Property
prop_roundTrip_xWingRecipientBytes = property $ do
  recipient <- forAll genXWingRecipient
  tripping
    recipient
    xWingRecipientToBytes
    bytesToXWingRecipient

-- | Test that 'encodeXWingRecipient' and 'decodeXWingRecipient' round trip, and
-- that the encoding exceeds the BIP173 length limit.
prop_roundTrip_encodeDecodeXWingRecipient :: Property
prop_roundTrip_encodeDecodeXWingRecipient = property $ do
  recipient <- forAll genXWingRecipient
  assert (T.length (encodeXWingRecipient recipient) > 90)
  tripping
    recipient
    encodeXWingRecipient
    decodeXWingRecipient

prop_golden_xWingRecipient_bech32 :: Property
prop_golden_xWingRecipient_bech32 =
  goldenTestWithEncoderAndDecoder
    (TE.encodeUtf8 . encodeXWingRecipient)
    (decodeXWingRecipient . TE.decodeUtf8)
    goldenXWingRecipient
    "test/golden/bech32/xwing-recipient/golden.txt"

-- | Test that 'decodeXWingRecipient' rejects a well-formed Bech32 string whose
-- payload is not a valid hybrid KEM encapsulation key.
prop_decodeXWingRecipient_rejectsMalformed :: Property
prop_decodeXWingRecipient_rejectsMalformed = withTests 1 . property $
  decodeXWingRecipient malformedText
    === Left DecodeXWingRecipientInvalidEncapsulationKeyError
  where
    -- 0xff coefficients exceed the ML-KEM-768 modulus, so the Bech32 decodes
    -- cleanly but the encapsulation key fails validation.
    malformedText =
      Bech32.encodeLenient
        xWingRecipientHrp
        (Bech32.dataPartFromBytes (BS.replicate 1216 0xff))
    xWingRecipientHrp =
      case Bech32.humanReadablePartFromText "age1pq" of
        Left _ -> error "prop_decodeXWingRecipient_rejectsMalformed: invalid HRP"
        Right hrp -> hrp

------------------------------------------------------------------------------
-- Golden examples
------------------------------------------------------------------------------

goldenX25519Recipient :: X25519Recipient
goldenX25519Recipient =
  case bytesToX25519Recipient (BA.replicate 32 0x41) of
    Nothing -> error "goldenX25519Recipient: impossible: could not construct X25519Recipient"
    Just x -> x

goldenXWingRecipient :: XWingRecipient
goldenXWingRecipient =
  case bytesToXWingRecipient (BS.replicate 1216 0x41) of
    Nothing -> error "goldenXWingRecipient: impossible: could not construct XWingRecipient"
    Just x -> x

------------------------------------------------------------------------------
-- Helpers
------------------------------------------------------------------------------

unsafeEncodeX25519Recipient :: X25519Recipient -> Text
unsafeEncodeX25519Recipient i =
  case encodeX25519Recipient i of
    Left err -> error $ "unsafeEncodeX25519Recipient: impossible: error encoding X25519Recipient: " <> show err
    Right t -> t
