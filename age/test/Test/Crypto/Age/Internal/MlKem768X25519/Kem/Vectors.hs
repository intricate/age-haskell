{-# LANGUAGE OverloadedStrings #-}

-- | X-Wing (mlkem768x25519) known-answer vectors from
-- <https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem spec/test-vectors.json>.
module Test.Crypto.Age.Internal.MlKem768X25519.Kem.Vectors
  ( KatVector (..)
  , loadKatVectors
  ) where

import Data.Aeson
  ( FromJSON (parseJSON), Object, eitherDecodeStrict, withObject, (.:) )
import Data.Aeson.Key ( Key )
import Data.Aeson.Types ( Parser )
import Data.ByteString ( ByteString )
import qualified Data.ByteString as BS
import Data.ByteString.Base16 ( decodeBase16Untyped )
import Data.Text ( Text )
import qualified Data.Text as T
import qualified Data.Text.Encoding as T
import Prelude

-- | One X-Wing known-answer vector, with fields decoded to raw bytes.
data KatVector = KatVector
  { kvSeed :: !ByteString
  , kvEseed :: !ByteString
  , kvPk :: !ByteString
  , kvCt :: !ByteString
  , kvSs :: !ByteString
  }

instance FromJSON KatVector where
  parseJSON = withObject "KatVector" $ \o ->
    KatVector
      <$> hexField o "seed"
      <*> hexField o "eseed"
      <*> hexField o "pk"
      <*> hexField o "ct"
      <*> hexField o "ss"

-- | Read an object field as a hex string and decode it to bytes.
hexField :: Object -> Key -> Parser ByteString
hexField o key = do
  t <- o .: key
  either (fail . T.unpack) pure (decodeBase16Untyped (T.encodeUtf8 (t :: Text)))

-- | Load the X-Wing known-answer vectors from the test data file.
loadKatVectors :: IO [KatVector]
loadKatVectors = do
  bs <- BS.readFile "test/test-vectors/xwing/test-vectors.json"
  either fail pure (eitherDecodeStrict bs)
