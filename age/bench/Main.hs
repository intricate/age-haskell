module Main ( main ) where

import Control.DeepSeq ( NFData (..) )
import Control.Monad.Except ( runExcept, runExceptT )
import Crypto.Age
  ( Identity (..)
  , Recipients (..)
  , conduitDecrypt
  , conduitEncrypt
  , decrypt
  , decryptLazy
  , encrypt
  , encryptLazy
  , generateX25519Identity
  , generateXWingIdentity
  , toX25519Recipient
  , toXWingRecipient
  )
import Data.ByteString ( ByteString )
import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as LBS
import Data.Conduit ( ConduitT, runConduit, yield, (.|) )
import qualified Data.Conduit.Combinators as C
import Data.List.NonEmpty ( NonEmpty )
import qualified Data.List.NonEmpty as NE
import Prelude
import Test.Tasty.Bench
  ( Benchmark, Benchmarkable, bench, bgroup, defaultMain, env, nf, nfIO )

main :: IO ()
main =
  defaultMain
    [ bgroup "age"
        [ payloadBenchmarks
        , headerBenchmarks
        ]
    ]

------------------------------------------------------------------------------
-- Payload
------------------------------------------------------------------------------

payloadBenchmarks :: Benchmark
payloadBenchmarks =
  bgroup "payload (X25519 recipient)"
    [ bgroup "encrypt" $ sized $ \ ~Fixture{fRecipients, fPlaintext} ->
        nfIO (orDie <$> runExceptT (encrypt fRecipients fPlaintext))
    , bgroup "decrypt" $ sized $ \ ~Fixture{fIdentities, fCiphertext} ->
        nf (orDie . decrypt fIdentities) fCiphertext
    , bgroup "encryptLazy" $ sized $ \ ~Fixture{fRecipients, fPlaintext} ->
        nfIO (orDie <$> runExceptT (encryptLazy fRecipients (toLazyPieces fPlaintext)))
    , bgroup "decryptLazy" $ sized $ \ ~Fixture{fIdentities, fCiphertext} ->
        nf (orDie . decryptLazy fIdentities . toLazyPieces) fCiphertext
    , bgroup "conduitEncrypt" $ sized $ \ ~Fixture{fRecipients, fPlaintext} ->
        nfIO $
          orDie
            <$> runExceptT
              (runConduit (sourcePieces fPlaintext .| conduitEncrypt fRecipients .| C.sinkNull))
    , bgroup "conduitDecrypt" $ sized $ \ ~Fixture{fIdentities, fCiphertext} ->
        nf
          ( \ct ->
              orDie . runExcept . runConduit $
                sourcePieces ct .| conduitDecrypt fIdentities .| C.sinkNull
          )
          fCiphertext
    ]
  where
    sized :: (Fixture -> Benchmarkable) -> [Benchmark]
    sized f =
      [ env (x25519Fixture (mib * 1024 * 1024)) $ \fixture ->
          bench (show mib <> " MiB") (f fixture)
      | mib <- [1, 8, 32 :: Int]
      ]

------------------------------------------------------------------------------
-- Header
------------------------------------------------------------------------------

-- | Per-recipient cost, measured on an empty payload.
headerBenchmarks :: Benchmark
headerBenchmarks =
  bgroup "header (empty payload)"
    [ bgroup "encrypt"
        [ env (x25519Fixture 0) $ \ ~Fixture{fRecipients} ->
            bench "x25519" $ nfIO (orDie <$> runExceptT (encrypt fRecipients BS.empty))
        , env xWingFixture $ \ ~Fixture{fRecipients} ->
            bench "xwing" $ nfIO (orDie <$> runExceptT (encrypt fRecipients BS.empty))
        ]
    , bgroup "decrypt"
        [ env (x25519Fixture 0) $ \ ~Fixture{fIdentities, fCiphertext} ->
            bench "x25519" $ nf (orDie . decrypt fIdentities) fCiphertext
        , env xWingFixture $ \ ~Fixture{fIdentities, fCiphertext} ->
            bench "xwing" $ nf (orDie . decrypt fIdentities) fCiphertext
        ]
    ]

------------------------------------------------------------------------------
-- Fixtures
------------------------------------------------------------------------------

-- | Keys, plaintext, and matching ciphertext for one benchmark.
data Fixture = Fixture
  { fIdentities :: !(NonEmpty Identity)
  , fRecipients :: !Recipients
  , fPlaintext :: !ByteString
  , fCiphertext :: !ByteString
  }

instance NFData Fixture where
  rnf Fixture{fPlaintext, fCiphertext} = rnf fPlaintext `seq` rnf fCiphertext

x25519Fixture :: Int -> IO Fixture
x25519Fixture size = do
  i <- generateX25519Identity
  mkFixture
    (NE.singleton (IdentityX25519 i))
    (RecipientsX25519 (NE.singleton (toX25519Recipient i)))
    (BS.replicate size 0x61)

xWingFixture :: IO Fixture
xWingFixture = do
  i <- generateXWingIdentity
  mkFixture
    (NE.singleton (IdentityXWing i))
    (RecipientsXWing (NE.singleton (toXWingRecipient i)))
    BS.empty

-- | Encrypt the plaintext and check that it decrypts back.
mkFixture :: NonEmpty Identity -> Recipients -> ByteString -> IO Fixture
mkFixture identities recipients plaintext = do
  ciphertext <- orDie <$> runExceptT (encrypt recipients plaintext)
  if orDie (decrypt identities ciphertext) == plaintext
    then pure (Fixture identities recipients plaintext ciphertext)
    else error "mkFixture: ciphertext does not decrypt to the plaintext"

------------------------------------------------------------------------------
-- Helpers
------------------------------------------------------------------------------

-- | Yield a byte string in 64 KiB pieces.
sourcePieces :: Monad m => ByteString -> ConduitT i ByteString m ()
sourcePieces = mapM_ yield . pieces

-- | Split a byte string into a lazy byte string of 64 KiB chunks.
toLazyPieces :: ByteString -> LBS.ByteString
toLazyPieces = LBS.fromChunks . pieces

pieces :: ByteString -> [ByteString]
pieces bs
  | BS.null bs = []
  | otherwise = let (x, rest) = BS.splitAt (64 * 1024) bs in x : pieces rest

orDie :: Show e => Either e a -> a
orDie = either (error . show) id
