{-# LANGUAGE TemplateHaskell #-}

module Test.Crypto.Age.Header
  ( tests
  ) where

import Crypto.Age.Header
  ( Header (..)
  , HeaderMac (..)
  , HeaderMacInput
  , Stanza (..)
  , computeHeaderMac
  , computeHeaderMacFromInput
  , headerBuilder
  , headerMacBuilder
  , headerMacParser
  , headerParser
  , headerParserWithMacInput
  , stanzaBuilder
  , unHeaderMacInput
  , stanzaParser
  )
import qualified Crypto.Hash as Crypto
import qualified Crypto.MAC.HMAC as Crypto
import Data.Attoparsec.ByteString ( parseOnly )
import Data.Conduit ( runConduitPure, yield, (.|) )
import Data.Conduit.Attoparsec ( sinkParserEither )
import Data.ByteString ( ByteString )
import qualified Data.ByteString as BS
import Data.ByteString.Builder ( Builder, toLazyByteString )
import qualified Data.List.NonEmpty as NE
import Hedgehog
  ( Property
  , annotateShow
  , checkParallel
  , discover
  , evalEither
  , forAll
  , forAllWith
  , property
  , tripping
  , (===)
  )
import qualified Hedgehog.Gen as Gen
import qualified Hedgehog.Range as Range
import Prelude
import Test.Crypto.Age.Header.Gen
  ( genHeader, genHeaderMac, genStanza, genStanzas )
import Test.Crypto.Age.Key.Gen ( genFileKey )
import Test.Crypto.Age.Key.Render ( unsafeRenderFileKey )
import Test.Golden ( goldenTestWithEncoderAndDecoder )

tests :: IO Bool
tests = checkParallel $$(discover)

------------------------------------------------------------------------------
-- Properties
------------------------------------------------------------------------------

-- | Test that 'stanzaBuilder' and 'stanzaParser' round trip.
prop_roundTrip_encodeParseStanza :: Property
prop_roundTrip_encodeParseStanza = property $ do
  stanza <- forAll genStanza
  tripping
    stanza
    (toStrictByteString . stanzaBuilder)
    (parseOnly stanzaParser)

-- | Test that 'headerMacBuilder' and 'headerMacParser' round trip.
prop_roundTrip_encodeParseHeaderMac :: Property
prop_roundTrip_encodeParseHeaderMac = property $ do
  headerMac <- forAll genHeaderMac
  tripping
    headerMac
    (toStrictByteString . headerMacBuilder)
    (parseOnly headerMacParser)

-- | Test that 'headerBuilder' and 'headerParser' round trip.
prop_roundTrip_encodeParseHeader :: Property
prop_roundTrip_encodeParseHeader = property $ do
  header <- forAll genHeader
  tripping
    header
    (toStrictByteString . headerBuilder)
    (parseOnly headerParser)

-- | Test that 'headerParserWithMacInput' returns the header bytes up to and
-- including the @---@ mark, when fed the serialized header in pieces of any
-- size.
prop_headerParserWithMacInput :: Property
prop_headerParserWithMacInput = property $ do
  header <- forAll genHeader
  let encoded = toStrictByteString (headerBuilder header)
  pieceSize <- forAll $ Gen.int (Range.constant 1 (BS.length encoded))
  (macInput, header') <- evalEither (parseInPieces pieceSize encoded)
  annotateShow macInput
  unHeaderMacInput macInput === macInputPrefix encoded
  header' === header

-- | Test that 'computeHeaderMacFromInput' over the parsed MAC input agrees
-- with 'computeHeaderMac'.
prop_computeHeaderMacFromInput :: Property
prop_computeHeaderMacFromInput = property $ do
  fileKey <- forAllWith unsafeRenderFileKey genFileKey
  stanzas <- forAll (genStanzas 10)
  let mac = computeHeaderMac fileKey stanzas
      encoded = toStrictByteString (headerBuilder (Header stanzas mac))
  (macInput, _) <- evalEither (parseOnly headerParserWithMacInput encoded)
  computeHeaderMacFromInput fileKey macInput === mac

prop_golden_stanza :: Property
prop_golden_stanza =
  goldenTestWithEncoderAndDecoder
    (toStrictByteString . stanzaBuilder)
    (parseOnly stanzaParser)
    goldenStanza
    "test/golden/binary/stanza/golden.bin"

prop_golden_headerMac :: Property
prop_golden_headerMac =
  goldenTestWithEncoderAndDecoder
    (toStrictByteString . headerMacBuilder)
    (parseOnly headerMacParser)
    goldenHeaderMac
    "test/golden/binary/header-mac/golden.bin"

prop_golden_header :: Property
prop_golden_header =
  goldenTestWithEncoderAndDecoder
    (toStrictByteString . headerBuilder)
    (parseOnly headerParser)
    goldenHeader
    "test/golden/binary/header/golden.bin"

------------------------------------------------------------------------------
-- Golden examples
------------------------------------------------------------------------------

goldenStanza :: Stanza
goldenStanza =
  Stanza
    { sTag = "tag"
    , sArgs = ["arg1", "arg2", "arg3", "aaaaaaaaaaaaaaaaaa"]
    , sBody = BS.replicate 1024 0x41
    }

goldenHeaderMac :: HeaderMac
goldenHeaderMac =
  case Crypto.digestFromByteString (BS.replicate 32 0x41) of
    Nothing -> error "goldenHeaderMac: impossible: could not construct HMAC"
    Just digest -> HeaderMac (Crypto.HMAC digest)

goldenHeader :: Header
goldenHeader =
  Header
    { hStanzas = goldenStanza NE.:| replicate 10 goldenStanza
    , hMac = goldenHeaderMac
    }

------------------------------------------------------------------------------
-- Helpers
------------------------------------------------------------------------------

toStrictByteString :: Builder -> ByteString
toStrictByteString = BS.toStrict . toLazyByteString

------------------------------------------------------------------------------
-- Helpers
------------------------------------------------------------------------------

-- | Parse with 'headerParserWithMacInput', feeding the input in pieces.
parseInPieces :: Int -> ByteString -> Either String (HeaderMacInput, Header)
parseInPieces n bs =
  either (Left . show) Right $
    runConduitPure $
      mapM_ yield (pieces bs)
        .| sinkParserEither headerParserWithMacInput
  where
    pieces x
      | BS.null x = []
      | otherwise = let (p, rest) = BS.splitAt n x in p : pieces rest

-- | Bytes of a serialized header up to and including the @---@ mark.
--
-- Only the MAC line starts with @---@. Stanza lines start with @->@ and body
-- lines are base64.
macInputPrefix :: ByteString -> ByteString
macInputPrefix encoded = BS.take (BS.length before + 4) encoded
  where
    (before, _) = BS.breakSubstring "\n---" encoded
