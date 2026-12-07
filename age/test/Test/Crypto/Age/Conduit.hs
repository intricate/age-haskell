{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE TemplateHaskell #-}

module Test.Crypto.Age.Conduit
  ( tests
  ) where

import Crypto.Age.Conduit
  ( RecipientEncryptionParams (..)
  , conduitEncryptEitherPure
  , decryptPayloadChunk
  , encryptPayloadChunk
  , mkRecipientEncryptionParams
  , sinkDecryptEither
  )
import Crypto.Age.Identity
  ( Identity (..), ScryptIdentity (..), toX25519Recipient, toXWingRecipient )
import Crypto.Age.Internal.MlKem768X25519.Kem
  ( KemRandomness, bytesToKemRandomness )
import Crypto.Age.Recipient ( Recipients (..), ScryptRecipient (..) )
import Crypto.Age.Scrypt ( WorkFactor (..) )
import qualified Data.ByteArray as BA
import qualified Data.ByteString as BS
import qualified Data.Conduit as C
import qualified Data.Conduit.List as CL
import qualified Data.List.NonEmpty as NE
import Hedgehog
  ( Gen
  , Property
  , annotateShow
  , checkParallel
  , discover
  , evalIO
  , failure
  , forAll
  , forAllWith
  , property
  , tripping
  , (/==)
  , (===)
  )
import qualified Hedgehog.Gen as Gen
import qualified Hedgehog.Range as Range
import Prelude
import Test.Crypto.Age.Identity.Gen
  ( genScryptIdentity, genX25519Identity, genXWingIdentity )
import Test.Crypto.Age.Key.Gen ( genFileKey, genPayloadKey, genPayloadKeyNonce )
import Test.Crypto.Age.Key.Render
  ( unsafeRenderFileKey, unsafeRenderPayloadKey )
import Test.Crypto.Age.Payload.Counter.Gen ( genPayloadChunkCounter )
import Test.Crypto.Age.Payload.Plaintext.Gen ( genPlaintextPayloadChunk )
import Test.Crypto.Age.Recipient.Gen ( genScryptRecipient, genX25519Recipients )
import Test.Crypto.Age.Scrypt.Gen ( genSalt, genWorkFactorInRange )

tests :: IO Bool
tests = checkParallel $$(discover)

------------------------------------------------------------------------------
-- Properties
------------------------------------------------------------------------------

-- | Test that 'encryptPayloadChunk' and 'decryptPayloadChunk' round trip.
prop_roundTrip_encryptDecryptPayloadChunk :: Property
prop_roundTrip_encryptDecryptPayloadChunk = property $ do
  payloadKey <- forAllWith unsafeRenderPayloadKey genPayloadKey
  counter <- forAll genPayloadChunkCounter
  plaintext <- forAll genPlaintextPayloadChunk
  tripping
    plaintext
    (encryptPayloadChunk payloadKey counter)
    (decryptPayloadChunk payloadKey counter)

-- | Test that 'conduitEncryptEitherPure' (pure variant of 'conduitEncrypt')
-- and 'conduitDecryptEither' round trip.
prop_roundTrip_conduitEncryptDecrypt :: Property
prop_roundTrip_conduitEncryptDecrypt = property $ do
  (senderId, recipients) <- forAll genSenderIdentityAndRecipients
  recipientParams <- forAll (genRecipientEncryptionParams recipients)
  fileKey <- forAllWith unsafeRenderFileKey genFileKey
  payloadKeyNonce <- forAll genPayloadKeyNonce
  expectedPlaintext <- forAll $ Gen.maybe $ Gen.bytes (Range.constant 0 1024)
  let sourcePlaintext =
        case expectedPlaintext of
          Just bs -> C.yield bs
          Nothing ->
            -- Testing the case where no plaintext is streamed.
            CL.sourceNull

  let ciphertextRes =
        C.runConduitPure $
          sourcePlaintext
            C..| sinkEncryptPure recipientParams fileKey payloadKeyNonce
  annotateShow ciphertextRes
  ciphertext <-
    case ciphertextRes of
      Left err -> fail $ "failed to encrypt plaintext: " <> show err
      Right c -> pure c

  let actualPlaintextRes =
        C.runConduitPure $
          C.yield ciphertext
            C..| sinkDecryptEither (NE.singleton senderId)
  actualPlaintext <-
    case actualPlaintextRes of
      Left err -> fail $ "failed to decrypt ciphertext: " <> show err
      Right p -> pure p

  case expectedPlaintext of
    Just bs -> bs === actualPlaintext
    Nothing ->
      -- In the case where we didn't stream any plaintext, we should've still
      -- created a valid age file where an empty byte string was encrypted.
      BS.empty === actualPlaintext
  where
    sinkEncryptPure recipientParams fileKey payloadKeyNonce =
      conduitEncryptEitherPure recipientParams fileKey payloadKeyNonce
        C..| go mempty
      where
        go acc = C.await >>= \case
          Nothing -> pure (Right acc)
          Just (Left err) -> pure (Left err)
          Just (Right bs) -> go (acc <> bs)

-- | Test that 'mkRecipientEncryptionParams' generates a fresh salt each time
-- for the same 'ScryptRecipient'.
prop_mkRecipientEncryptionParams_freshScryptSalt :: Property
prop_mkRecipientEncryptionParams_freshScryptSalt = property $ do
  recipient <- forAll genScryptRecipient
  params1 <- evalIO (mkRecipientEncryptionParams (RecipientsScrypt recipient))
  params2 <- evalIO (mkRecipientEncryptionParams (RecipientsScrypt recipient))
  case (params1, params2) of
    (RecipientEncryptionParamsScrypt _ salt1, RecipientEncryptionParamsScrypt _ salt2) ->
      salt1 /== salt2
    _ -> failure

------------------------------------------------------------------------------
-- Generators
------------------------------------------------------------------------------

genSenderIdentityAndRecipients :: Gen (Identity, Recipients)
genSenderIdentityAndRecipients =
  Gen.choice
    [ genSenderScryptIdentityAndRecipients
    , genSenderX25519IdentityAndRecipients
    , genSenderXWingIdentityAndRecipients
    ]
  where
    genSenderScryptIdentityAndRecipients :: Gen (Identity, Recipients)
    genSenderScryptIdentityAndRecipients = do
      identity@ScryptIdentity
        { siPassphrase
        , siMaxWorkFactor = WorkFactor maxWorkFactor
        } <- genScryptIdentity
      workFactor <- genWorkFactorInRange (Range.constant 1 maxWorkFactor)
      let recipient =
            ScryptRecipient
              { srPassphrase = siPassphrase
              , srWorkFactor = workFactor
              }
      pure (IdentityScrypt identity, RecipientsScrypt recipient)

    genSenderX25519IdentityAndRecipients :: Gen (Identity, Recipients)
    genSenderX25519IdentityAndRecipients = do
      senderId <- genX25519Identity
      let senderRecip = toX25519Recipient senderId
      moreRecipients <- genX25519Recipients 10
      pure (IdentityX25519 senderId, RecipientsX25519 (NE.singleton senderRecip <> moreRecipients))

    -- The extra recipients are derived from generated identities so they are
    -- valid hybrid KEM encapsulation keys.
    genSenderXWingIdentityAndRecipients :: Gen (Identity, Recipients)
    genSenderXWingIdentityAndRecipients = do
      senderId <- genXWingIdentity
      moreIdentities <- Gen.list (Range.constant 0 9) genXWingIdentity
      let recipients =
            toXWingRecipient senderId NE.:| map toXWingRecipient moreIdentities
      pure (IdentityXWing senderId, RecipientsXWing recipients)

genRecipientEncryptionParams :: Recipients -> Gen RecipientEncryptionParams
genRecipientEncryptionParams recipients =
  case recipients of
    RecipientsScrypt r -> RecipientEncryptionParamsScrypt r <$> genSalt
    RecipientsX25519 rs ->
      RecipientEncryptionParamsX25519
        <$> mapM (\r -> (,) r <$> genX25519Identity) rs
    RecipientsXWing rs ->
      RecipientEncryptionParamsXWing
        <$> mapM (\r -> (,) r <$> genKemRandomness) rs

genKemRandomness :: Gen KemRandomness
genKemRandomness = do
  bs <- Gen.bytes (Range.singleton 64)
  case bytesToKemRandomness (BA.convert bs) of
    Nothing -> fail "failed to generate a KemRandomness"
    Just r -> pure r
