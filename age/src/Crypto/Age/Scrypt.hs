{-# LANGUAGE PatternSynonyms #-}

-- | @scrypt@-related types and utilities.
module Crypto.Age.Scrypt
  ( -- * Passphrase
    Passphrase (Passphrase)
  , unPassphrase
  , mkPassphrase

    -- * Salt
  , Salt (Salt)
  , bytesToSalt
  , saltToBytes
  , generateSalt

    -- * Work factor
  , WorkFactor (WorkFactor)
  , unWorkFactor
  , mkWorkFactor
  , workFactorBuilder
  , workFactorParser
  , defaultWorkFactor
  , defaultMaxWorkFactor
  ) where

import Control.Monad ( when )
import qualified Crypto.Random as Crypto
import Data.Attoparsec.ByteString ( Parser, endOfInput, peekWord8' )
import Data.Attoparsec.ByteString.Char8 ( decimal )
import Data.ByteArray ( ScrubbedBytes )
import qualified Data.ByteArray as BA
import Data.ByteString ( ByteString )
import qualified Data.ByteString as BS
import Data.ByteString.Builder ( Builder )
import qualified Data.ByteString.Builder as Builder
import Data.Word ( Word8 )
import Prelude

-- | @scrypt@ passphrase.
--
-- Note that this type's 'Eq' instance performs a constant-time equality
-- check.
newtype Passphrase = MkPassphrase
  { unPassphrase :: ScrubbedBytes }
  deriving newtype (Show, Eq)

pattern Passphrase :: ScrubbedBytes -> Passphrase
pattern Passphrase bs <- MkPassphrase bs

{-# COMPLETE Passphrase #-}

-- | Construct a 'Passphrase'.
--
-- An empty passphrase is rejected with 'Nothing'.
mkPassphrase :: ScrubbedBytes -> Maybe Passphrase
mkPassphrase bs
  | BA.null bs = Nothing
  | otherwise = Just (MkPassphrase bs)

-- | @scrypt@ salt.
newtype Salt = MkSalt
  { unSalt :: ByteString }
  deriving newtype (Show, Eq)

pattern Salt :: ByteString -> Salt
pattern Salt bs <- MkSalt bs

{-# COMPLETE Salt #-}

-- | Construct a 'Salt' from bytes.
--
-- If the provided byte string does not have a length of 16 (128 bits),
-- 'Nothing' is returned.
bytesToSalt :: ByteString -> Maybe Salt
bytesToSalt bs
  | BS.length bs == 16 = Just (MkSalt bs)
  | otherwise = Nothing

-- | Get the raw bytes associated with a 'Salt'.
saltToBytes :: Salt -> ByteString
saltToBytes = unSalt

-- | Randomly generate a 'Salt' from the operating system's CSPRNG.
generateSalt :: IO Salt
generateSalt = MkSalt <$> Crypto.getRandomBytes 16

-- | Minimum work factor (@1@).
minWorkFactor :: Word8
minWorkFactor = 1

-- | Maximum work factor (@30@).
--
-- This matches the Go reference implementation. Higher values would make
-- @scrypt@ allocate an impractical amount of memory.
maxWorkFactor :: Word8
maxWorkFactor = 30

-- | @scrypt@ \"work factor\" (as it is referred to in the age specification).
--
-- This value is used in calculating the
-- [@scrypt@ cost parameter (also referred to as @N@)](https://www.rfc-editor.org/rfc/rfc7914#section-2):
--
-- > N = 2 ^ work_factor
newtype WorkFactor = MkWorkFactor
  { unWorkFactor :: Word8 }
  deriving newtype (Show, Eq)

instance Bounded WorkFactor where
  minBound = MkWorkFactor minWorkFactor
  maxBound = MkWorkFactor maxWorkFactor

pattern WorkFactor :: Word8 -> WorkFactor
pattern WorkFactor w8 <- MkWorkFactor w8

{-# COMPLETE WorkFactor #-}

-- | Construct a 'WorkFactor' value.
--
-- If the provided value is @0@ or greater than @30@, this function will return
-- 'Nothing'.
mkWorkFactor :: Word8 -> Maybe WorkFactor
mkWorkFactor w8
  | w8 >= minWorkFactor && w8 <= maxWorkFactor = Just (MkWorkFactor w8)
  | otherwise = Nothing

-- | 'WorkFactor' encoder.
workFactorBuilder :: WorkFactor -> Builder
workFactorBuilder = Builder.word8Dec . unWorkFactor

-- | 'WorkFactor' parser.
workFactorParser :: Parser WorkFactor
workFactorParser = do
  firstByte <- peekWord8'
  when (firstByte == 0x30) $
    -- Leading zeroes are disallowed
    fail "expected digit from 1 to 9"

  parsedDigits <- decimal <* endOfInput :: Parser Integer
  when (parsedDigits <= 0) $
    fail "expected integer greater than 0"
  when (parsedDigits > fromIntegral maxWorkFactor) $
    fail ("expected integer no greater than " <> show maxWorkFactor)
  pure $ MkWorkFactor (fromIntegral parsedDigits)

-- | Default work factor used when encrypting (@18@).
--
-- This matches the Go reference implementation, which targets about one
-- second on a modern machine.
defaultWorkFactor :: WorkFactor
defaultWorkFactor = MkWorkFactor 18

-- | Default maximum work factor accepted when decrypting (@22@).
--
-- This matches the Go reference implementation.
defaultMaxWorkFactor :: WorkFactor
defaultMaxWorkFactor = MkWorkFactor 22
