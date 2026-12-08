{-# LANGUAGE TemplateHaskell #-}

module Test.Crypto.Age.Buffered
  ( tests
  ) where

import Control.Monad.Except ( runExceptT )
import Crypto.Age.Buffered ( decrypt, decryptLazy, encrypt, encryptLazy )
import Crypto.Age.Identity ( Identity (..), X25519Identity, toX25519Recipient )
import Crypto.Age.Recipient ( Recipients (..) )
import Data.ByteString ( ByteString )
import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as LBS
import qualified Data.List.NonEmpty as NE
import Hedgehog
  ( Gen
  , Property
  , PropertyT
  , checkParallel
  , discover
  , evalEither
  , evalIO
  , forAll
  , property
  , withTests
  , (===)
  )
import qualified Hedgehog.Gen as Gen
import qualified Hedgehog.Range as Range
import Prelude
import Test.Crypto.Age.Identity.Gen ( genX25519Identity )

tests :: IO Bool
tests = checkParallel $$(discover)

------------------------------------------------------------------------------
-- Properties
------------------------------------------------------------------------------

-- | Test that 'encrypt' and 'decrypt' round trip across multiple chunks.
prop_roundTrip_encryptDecrypt :: Property
prop_roundTrip_encryptDecrypt = withTests 30 . property $ do
  identity <- forAll genX25519Identity
  plaintext <- forAll genMultiChunkPlaintext
  ciphertext <- encryptTo identity plaintext
  plaintext' <- evalEither (decrypt (NE.singleton (IdentityX25519 identity)) ciphertext)
  plaintext === plaintext'

-- | Test that 'encryptLazy' and 'decryptLazy' round trip across multiple
-- chunks, with the lazy input split at arbitrary points.
prop_roundTrip_encryptDecryptLazy :: Property
prop_roundTrip_encryptDecryptLazy = withTests 30 . property $ do
  identity <- forAll genX25519Identity
  plaintext <- forAll genMultiChunkPlaintext
  pieceSize <- forAll $ Gen.int (Range.constant 1 (100 * 1024))
  let recipients = RecipientsX25519 (NE.singleton (toX25519Recipient identity))
  ciphertext <-
    evalEither =<< evalIO (runExceptT (encryptLazy recipients (toLazyPieces pieceSize plaintext)))
  plaintext' <-
    evalEither (decryptLazy (NE.singleton (IdentityX25519 identity)) ciphertext)
  LBS.fromStrict plaintext === plaintext'

------------------------------------------------------------------------------
-- Helpers
------------------------------------------------------------------------------

-- | Generate a plaintext of up to three 64 KiB chunks plus a remainder.
--
-- Includes exact multiples of 64 KiB. Byte values change every 1000 bytes, so
-- each chunk has different content and a reordering of chunks is detected.
genMultiChunkPlaintext :: Gen ByteString
genMultiChunkPlaintext = do
  len <-
    Gen.choice
      [ Gen.int (Range.constant 0 (3 * chunkSize + 100))
      , (* chunkSize) <$> Gen.int (Range.constant 1 3)
      ]
  offset <- Gen.int (Range.constant 0 255)
  pure $ fst (BS.unfoldrN len (\i -> Just (fromIntegral (i `div` 1000 + offset), i + 1)) (0 :: Int))
  where
    chunkSize :: Int
    chunkSize = 64 * 1024

-- | Encrypt a plaintext to the recipient of the given identity.
encryptTo :: X25519Identity -> ByteString -> PropertyT IO ByteString
encryptTo identity plaintext = do
  let recipients = RecipientsX25519 (NE.singleton (toX25519Recipient identity))
  evalEither =<< evalIO (runExceptT (encrypt recipients plaintext))

-- | Split a byte string into lazy chunks of the given size.
toLazyPieces :: Int -> ByteString -> LBS.ByteString
toLazyPieces n = LBS.fromChunks . go
  where
    go bs
      | BS.null bs = []
      | otherwise = let (x, rest) = BS.splitAt n bs in x : go rest
