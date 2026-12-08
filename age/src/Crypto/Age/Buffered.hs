{-# LANGUAGE LambdaCase #-}

-- | Buffered encryption and decryption of age files.
module Crypto.Age.Buffered
  ( -- * Encryption
    encrypt
  , encryptLazy

    -- * Decryption
  , decrypt
  , decryptLazy
  ) where

import Control.Monad.Except ( ExceptT (..) )
import Crypto.Age.Conduit
  ( DecryptError
  , EncryptError
  , conduitDecryptEither
  , conduitEncrypt
  , sinkDecryptEither
  , sinkEncrypt
  )
import Crypto.Age.Identity ( Identity )
import Crypto.Age.Recipient ( Recipients )
import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as LBS
import Data.Conduit ( ConduitT, await, runConduit, runConduitPure, yield, (.|) )
import qualified Data.Conduit.Combinators as C
import Data.List.NonEmpty ( NonEmpty )
import Prelude

-------------------------------------------------------------------------------
-- Encryption
-------------------------------------------------------------------------------

-- | Encrypt a strict 'BS.ByteString'.
encrypt :: Recipients -> BS.ByteString -> ExceptT EncryptError IO BS.ByteString
encrypt recipients plaintext =
  runConduit $
    yield plaintext .| sinkEncrypt recipients

-- | Encrypt a lazy 'LBS.ByteString'.
encryptLazy :: Recipients -> LBS.ByteString -> ExceptT EncryptError IO LBS.ByteString
encryptLazy recipients plaintext =
  runConduit $
    C.sourceLazy plaintext .| conduitEncrypt recipients .| C.sinkLazy

-------------------------------------------------------------------------------
-- Decryption
-------------------------------------------------------------------------------

-- | Decrypt a strict 'BS.ByteString'.
decrypt :: NonEmpty Identity -> BS.ByteString -> Either DecryptError BS.ByteString
decrypt identities ciphertext = runConduitPure $ yield ciphertext .| sinkDecryptEither identities

-- | Decrypt a lazy 'LBS.ByteString'.
decryptLazy :: NonEmpty Identity -> LBS.ByteString -> Either DecryptError LBS.ByteString
decryptLazy identities ciphertext =
  runConduitPure $
    C.sourceLazy ciphertext .| conduitDecryptEither identities .| sinkLazyEither

-------------------------------------------------------------------------------
-- Helpers
-------------------------------------------------------------------------------

-- | Collect a stream of byte strings into a lazy byte string, stopping at the
-- first error.
sinkLazyEither ::
  Monad m =>
  ConduitT (Either e BS.ByteString) o m (Either e LBS.ByteString)
sinkLazyEither = go []
  where
    -- Chunks are collected in reverse and turned into a lazy byte string once
    -- at the end. Appending lazy byte strings walks the accumulated chunk list
    -- on every chunk, which is quadratic in the number of chunks.
    go acc = await >>= \case
      Nothing -> pure (Right (LBS.fromChunks (reverse acc)))
      Just (Left err) -> pure (Left err)
      Just (Right bs) -> go (bs : acc)
