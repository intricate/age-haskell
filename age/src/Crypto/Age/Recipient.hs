-- | age file recipients.
module Crypto.Age.Recipient
  ( -- * Recipients
    Recipients (..)
    -- * @scrypt@
  , ScryptRecipient (..)
  , mkScryptRecipient
    -- * X25519
  , X25519Recipient (..)
  , bytesToX25519Recipient
  , x25519RecipientToBytes
  , encodeX25519Recipient
  , DecodeX25519RecipientError (..)
  , decodeX25519Recipient
    -- * X-Wing
  , XWingRecipient (..)
  , bytesToXWingRecipient
  , xWingRecipientToBytes
  , encodeXWingRecipient
  , DecodeXWingRecipientError (..)
  , decodeXWingRecipient
  ) where

import qualified Codec.Binary.Bech32 as Bech32
import Control.Monad ( when )
import Crypto.Age.Internal.MlKem768X25519.Kem
  ( KemEncapKey, bytesToKemEncapKey, kemEncapKeyToBytes )
import Crypto.Age.Scrypt ( Passphrase, WorkFactor, defaultWorkFactor )
import qualified Crypto.Error as Crypto
import qualified Crypto.PubKey.Curve25519 as Curve25519
import Data.Bifunctor ( first )
import qualified Data.ByteArray as BA
import Data.ByteString ( ByteString )
import Data.List.NonEmpty ( NonEmpty )
import Data.Text ( Text )
import Prelude

-- | [@scrypt@ recipient](https://github.com/C2SP/C2SP/blob/91935d7157cb3860351ffebbad1e6f6153e8efc8/age.md#the-scrypt-recipient-type).
data ScryptRecipient = ScryptRecipient
  { -- | Passphrase.
    srPassphrase :: !Passphrase
  , -- | @scrypt@ work factor.
    srWorkFactor :: !WorkFactor
  } deriving stock (Show, Eq)

-- | Construct a 'ScryptRecipient' with the default work factor.
--
-- See 'defaultWorkFactor'.
mkScryptRecipient :: Passphrase -> ScryptRecipient
mkScryptRecipient p =
  ScryptRecipient
    { srPassphrase = p
    , srWorkFactor = defaultWorkFactor
    }

-- | [X25519 recipient](https://github.com/C2SP/C2SP/blob/91935d7157cb3860351ffebbad1e6f6153e8efc8/age.md#the-x25519-recipient-type).
newtype X25519Recipient = X25519Recipient
  { -- | Recipient's Curve25519 public key.
    unX25519Recipient :: Curve25519.PublicKey
  } deriving stock (Show, Eq)

-- | Construct an 'X25519Recipient' from the raw bytes of a Curve25519 public
-- key.
--
-- If the provided byte string does not have a length of 32 (256 bits),
-- 'Nothing' is returned.
bytesToX25519Recipient :: ByteString -> Maybe X25519Recipient
bytesToX25519Recipient =
  (X25519Recipient <$>)
    . Crypto.maybeCryptoError
    . Curve25519.publicKey

-- | Get the raw Curve25519 public key bytes associated with an
-- 'X25519Recipient'.
x25519RecipientToBytes :: X25519Recipient -> ByteString
x25519RecipientToBytes = BA.convert . unX25519Recipient

x25519RecipientBech32Hrp :: Bech32.HumanReadablePart
x25519RecipientBech32Hrp =
  case Bech32.humanReadablePartFromText "age" of
    Left _ -> error "x25519RecipientBech32Hrp: impossible: \"age\" is an invalid HRP"
    Right hrp -> hrp

-- | Encode an 'X25519Recipient' as
-- [Bech32](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki).
--
-- The encoded key always fits within the BIP173 length limit, so this cannot
-- fail.
encodeX25519Recipient :: X25519Recipient -> Text
encodeX25519Recipient r =
  Bech32.encodeLenient
    x25519RecipientBech32Hrp
    (Bech32.dataPartFromBytes $ x25519RecipientToBytes r)

-- | Error decoding an 'X25519Recipient' from Bech32.
data DecodeX25519RecipientError
  = -- | Bech32 decoding error.
    DecodeX25519RecipientBech32DecodingError !Bech32.DecodingError
  | -- | Invalid Bech32 human-readable part.
    DecodeX25519RecipientInvalidHumanReadablePartError
      -- | Expected Bech32 human-readable part.
      !Bech32.HumanReadablePart
      -- | Actual Bech32 human-readable part.
      !Bech32.HumanReadablePart
  | -- | Invalid Bech32 data part.
    DecodeX25519RecipientInvalidDataPartError
  | -- | Invalid Curve25519 public key size.
    DecodeX25519RecipientInvalidPublicKeySizeError
  deriving stock (Show, Eq)

-- | Decode an 'X25519Recipient' from
-- [Bech32](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki).
decodeX25519Recipient :: Text -> Either DecodeX25519RecipientError X25519Recipient
decodeX25519Recipient t = do
  (hrp, dp) <- first DecodeX25519RecipientBech32DecodingError (Bech32.decode t)
  when
    (x25519RecipientBech32Hrp /= hrp)
    (Left $ DecodeX25519RecipientInvalidHumanReadablePartError x25519RecipientBech32Hrp hrp)
  dpBs <-
    case Bech32.dataPartToBytes dp of
      Nothing -> Left DecodeX25519RecipientInvalidDataPartError
      Just bs -> Right bs
  case bytesToX25519Recipient dpBs of
    Nothing -> Left DecodeX25519RecipientInvalidPublicKeySizeError
    Just r -> Right r

-- | [X-Wing recipient](https://c2sp.org/age@v1.1.0).
newtype XWingRecipient = XWingRecipient
  { -- | Recipient's hybrid KEM encapsulation key.
    unXWingRecipient :: KemEncapKey
  } deriving stock (Show, Eq)

-- | Construct an 'XWingRecipient' from the raw bytes of a hybrid KEM
-- encapsulation key.
--
-- If the provided byte string does not have a length of 1216 (the hybrid KEM
-- encapsulation key size), 'Nothing' is returned.
bytesToXWingRecipient :: ByteString -> Maybe XWingRecipient
bytesToXWingRecipient = fmap XWingRecipient . bytesToKemEncapKey

-- | Get the raw hybrid KEM encapsulation key bytes associated with an
-- 'XWingRecipient'.
xWingRecipientToBytes :: XWingRecipient -> ByteString
xWingRecipientToBytes = kemEncapKeyToBytes . unXWingRecipient

-- | Bech32 human-readable part for an 'XWingRecipient'.
xWingRecipientBech32Hrp :: Bech32.HumanReadablePart
xWingRecipientBech32Hrp =
  case Bech32.humanReadablePartFromText "age1pq" of
    Left _ -> error "xWingRecipientBech32Hrp: impossible: \"age1pq\" is an invalid HRP"
    Right hrp -> hrp

-- | Encode an 'XWingRecipient' as
-- [Bech32](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki).
--
-- The encapsulation key exceeds the BIP173 length limit, so this uses the
-- length-unlimited Bech32 encoding.
encodeXWingRecipient :: XWingRecipient -> Text
encodeXWingRecipient r =
  Bech32.encodeLenient
    xWingRecipientBech32Hrp
    (Bech32.dataPartFromBytes $ xWingRecipientToBytes r)

-- | Error decoding an 'XWingRecipient' from Bech32.
data DecodeXWingRecipientError
  = -- | Bech32 decoding error.
    DecodeXWingRecipientBech32DecodingError !Bech32.DecodingError
  | -- | Invalid Bech32 human-readable part.
    DecodeXWingRecipientInvalidHumanReadablePartError
      -- | Expected Bech32 human-readable part.
      !Bech32.HumanReadablePart
      -- | Actual Bech32 human-readable part.
      !Bech32.HumanReadablePart
  | -- | Invalid Bech32 data part.
    DecodeXWingRecipientInvalidDataPartError
  | -- | Invalid hybrid KEM encapsulation key.
    DecodeXWingRecipientInvalidEncapsulationKeyError
  deriving stock (Show, Eq)

-- | Decode an 'XWingRecipient' from
-- [Bech32](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki).
decodeXWingRecipient :: Text -> Either DecodeXWingRecipientError XWingRecipient
decodeXWingRecipient t = do
  (hrp, dp) <- first DecodeXWingRecipientBech32DecodingError (Bech32.decodeLenient t)
  when
    (xWingRecipientBech32Hrp /= hrp)
    (Left $ DecodeXWingRecipientInvalidHumanReadablePartError xWingRecipientBech32Hrp hrp)
  dpBs <-
    case Bech32.dataPartToBytes dp of
      Nothing -> Left DecodeXWingRecipientInvalidDataPartError
      Just bs -> Right bs
  case bytesToXWingRecipient dpBs of
    Nothing -> Left DecodeXWingRecipientInvalidEncapsulationKeyError
    Just r -> Right r

-- | Collection of age file recipients.
data Recipients
  = -- | @scrypt@ recipient.
    --
    -- As noted in the
    -- [age specification](https://github.com/C2SP/C2SP/blob/34a9210873230d2acaa4a4c9c5d4d1119b2ee77d/age.md#scrypt-recipient-stanza),
    -- no other stanzas can be specified in the header when there is an
    -- @scrypt@ stanza. This is to uphold an expectation of authentication that
    -- is implicit in password-based encryption.
    --
    -- As a result, only one @scrypt@ recipient can be specified.
    RecipientsScrypt !ScryptRecipient
  | -- | X25519 recipients.
    RecipientsX25519 !(NonEmpty X25519Recipient)
  | -- | X-Wing recipients.
    RecipientsXWing !(NonEmpty XWingRecipient)
  deriving stock (Show, Eq)
