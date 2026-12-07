-- | Command-line driver for round-tripping age files against other
-- implementations.
--
-- Supports X25519 and X-Wing (@mlkem768x25519@) keys. Identity files use the
-- same format as @age-keygen@: one Bech32 secret key per line, with blank lines
-- and @#@ comments ignored.
module Main ( main ) where

import Conduit ( ConduitT, runConduit, sinkLazy, yield, (.|) )
import Control.Monad.Except ( runExceptT )
import Crypto.Age
  ( Identity (..)
  , Recipients (..)
  , X25519Recipient
  , XWingRecipient
  , conduitArmor
  , conduitUnarmor
  , decodeX25519Identity
  , decodeX25519Recipient
  , decodeXWingIdentity
  , decodeXWingRecipient
  , decrypt
  , encodeX25519Identity
  , encodeX25519Recipient
  , encodeXWingIdentity
  , encodeXWingRecipient
  , encrypt
  , generateX25519Identity
  , generateXWingIdentity
  , toX25519Recipient
  , toXWingRecipient
  )
import Data.ByteString ( ByteString )
import qualified Data.ByteString as BS
import qualified Data.ByteString.Lazy as LBS
import Data.Either ( partitionEithers )
import Data.List.NonEmpty ( NonEmpty )
import qualified Data.List.NonEmpty as NE
import Data.Text ( Text )
import qualified Data.Text as T
import qualified Data.Text.IO as T
import Options.Applicative
  ( Parser
  , ParserInfo
  , argument
  , command
  , execParser
  , fullDesc
  , help
  , helper
  , hsubparser
  , info
  , long
  , metavar
  , progDesc
  , short
  , some
  , str
  , strOption
  , switch
  , (<**>)
  )
import Prelude
import System.Exit ( die )

-- | Driver subcommand.
data Command
  = CommandKeygen !KeygenOptions
  | CommandEncrypt !EncryptOptions
  | CommandDecrypt !DecryptOptions

-- | Options for @keygen@.
data KeygenOptions = KeygenOptions
  { koPostQuantum :: !Bool
  , koOutput :: !FilePath
  }

-- | Options for @encrypt@.
data EncryptOptions = EncryptOptions
  { eoArmor :: !Bool
  , eoRecipients :: !(NonEmpty Text)
  , eoOutput :: !FilePath
  , eoInput :: !FilePath
  }

-- | Options for @decrypt@.
data DecryptOptions = DecryptOptions
  { doIdentityFile :: !FilePath
  , doOutput :: !FilePath
  , doInput :: !FilePath
  }

main :: IO ()
main =
  execParser parserInfo >>= \case
    CommandKeygen o -> runKeygen o
    CommandEncrypt o -> runEncrypt o
    CommandDecrypt o -> runDecrypt o

parserInfo :: ParserInfo Command
parserInfo =
  info
    (commandParser <**> helper)
    (fullDesc <> progDesc "Round-trip age files against other implementations")

commandParser :: Parser Command
commandParser =
  hsubparser $
    command "keygen" (info (CommandKeygen <$> keygenParser) (progDesc "Generate an identity file and print its recipient"))
      <> command "encrypt" (info (CommandEncrypt <$> encryptParser) (progDesc "Encrypt a file to recipients"))
      <> command "decrypt" (info (CommandDecrypt <$> decryptParser) (progDesc "Decrypt a binary or armored file"))

keygenParser :: Parser KeygenOptions
keygenParser =
  KeygenOptions
    <$> switch (long "pq" <> help "Generate an X-Wing (mlkem768x25519) identity")
    <*> strOption (short 'o' <> long "output" <> metavar "FILE" <> help "Identity file to write")

encryptParser :: Parser EncryptOptions
encryptParser =
  EncryptOptions
    <$> switch (short 'a' <> long "armor" <> help "ASCII-armor the output")
    <*> (NE.fromList <$> some (strOption (short 'r' <> long "recipient" <> metavar "RECIPIENT" <> help "Bech32 recipient")))
    <*> strOption (short 'o' <> long "output" <> metavar "FILE" <> help "Output file")
    <*> argument str (metavar "INPUT")

decryptParser :: Parser DecryptOptions
decryptParser =
  DecryptOptions
    <$> strOption (short 'i' <> long "identity" <> metavar "FILE" <> help "Identity file")
    <*> strOption (short 'o' <> long "output" <> metavar "FILE" <> help "Output file")
    <*> argument str (metavar "INPUT")

runKeygen :: KeygenOptions -> IO ()
runKeygen KeygenOptions{koPostQuantum, koOutput} = do
  (secretKey, recipient) <-
    if koPostQuantum
      then do
        i <- generateXWingIdentity
        sk <- orDie (encodeXWingIdentity i)
        pure (sk, encodeXWingRecipient (toXWingRecipient i))
      else do
        i <- generateX25519Identity
        sk <- orDie (encodeX25519Identity i)
        r <- orDie (encodeX25519Recipient (toX25519Recipient i))
        pure (sk, r)
  T.writeFile koOutput (T.unlines ["# public key: " <> recipient, secretKey])
  T.putStrLn recipient

runEncrypt :: EncryptOptions -> IO ()
runEncrypt EncryptOptions{eoArmor, eoRecipients, eoOutput, eoInput} = do
  recipients <- parseRecipients eoRecipients
  plaintext <- BS.readFile eoInput
  ciphertext <- orDie =<< runExceptT (encrypt recipients plaintext)
  output <-
    if eoArmor
      then orDie =<< runExceptT (runConduit (yield ciphertext .| conduitArmor .| sinkStrict))
      else pure ciphertext
  BS.writeFile eoOutput output

runDecrypt :: DecryptOptions -> IO ()
runDecrypt DecryptOptions{doIdentityFile, doOutput, doInput} = do
  identities <- readIdentityFile doIdentityFile
  raw <- BS.readFile doInput
  ciphertext <-
    if "-----BEGIN" `BS.isPrefixOf` raw
      then orDie =<< runExceptT (runConduit (yield raw .| conduitUnarmor .| sinkStrict))
      else pure raw
  plaintext <- orDie (decrypt identities ciphertext)
  BS.writeFile doOutput plaintext

-- | Parses Bech32 recipients, which must all be the same type.
parseRecipients :: NonEmpty Text -> IO Recipients
parseRecipients ts = do
  parsed <- mapM parseRecipient (NE.toList ts)
  case partitionEithers parsed of
    (x : xs, []) -> pure (RecipientsX25519 (x NE.:| xs))
    ([], x : xs) -> pure (RecipientsXWing (x NE.:| xs))
    _ -> die "cannot mix X25519 and X-Wing recipients"
  where
    parseRecipient :: Text -> IO (Either X25519Recipient XWingRecipient)
    parseRecipient t
      | "age1pq1" `T.isPrefixOf` t = Right <$> orDie (decodeXWingRecipient t)
      | otherwise = Left <$> orDie (decodeX25519Recipient t)

-- | Reads X25519 and X-Wing identities from an @age-keygen@ style file.
readIdentityFile :: FilePath -> IO (NonEmpty Identity)
readIdentityFile path = do
  ls <- filter isKeyLine . map T.strip . T.lines <$> T.readFile path
  identities <- mapM parseIdentity ls
  maybe (die ("no identities in " <> path)) pure (NE.nonEmpty identities)
  where
    isKeyLine :: Text -> Bool
    isKeyLine l = not (T.null l) && not ("#" `T.isPrefixOf` l)

    parseIdentity :: Text -> IO Identity
    parseIdentity l
      | "AGE-SECRET-KEY-PQ-" `T.isPrefixOf` l = IdentityXWing <$> orDie (decodeXWingIdentity l)
      | otherwise = IdentityX25519 <$> orDie (decodeX25519Identity l)

sinkStrict :: Monad m => ConduitT ByteString o m ByteString
sinkStrict = LBS.toStrict <$> sinkLazy

orDie :: Show e => Either e a -> IO a
orDie = either (die . show) pure
