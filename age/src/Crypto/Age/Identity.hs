module Crypto.Age.Identity
  ( -- * Identity
    Identity (..)

    -- ** @scrypt@
  , ScryptIdentity (..)
  , mkScryptIdentity

    -- ** X25519
  , X25519Identity (..)
  , bytesToX25519Identity
  , x25519IdentityToBytes
  , toX25519Recipient
  , generateX25519Identity
  , encodeX25519Identity
  , DecodeX25519IdentityError (..)
  , decodeX25519Identity

    -- ** X-Wing
  , XWingIdentity (..)
  , bytesToXWingIdentity
  , xWingIdentityToBytes
  , toXWingRecipient
  , generateXWingIdentity
  , encodeXWingIdentity
  , DecodeXWingIdentityError (..)
  , decodeXWingIdentity
  ) where

import qualified Codec.Binary.Bech32 as Bech32
import Control.Monad ( when )
import Crypto.Age.Internal.MlKem768X25519.Kem
  ( KemDecapKey
  , bytesToKemDecapKey
  , generateKemKeyPair
  , kemDecapKeyToBytes
  , kemDecapToEncap
  )
import Crypto.Age.Recipient ( X25519Recipient (..), XWingRecipient (..) )
import Crypto.Age.Scrypt ( Passphrase, WorkFactor, defaultMaxWorkFactor )
import qualified Crypto.Error as Crypto
import qualified Crypto.PubKey.Curve25519 as Curve25519
import Data.Bifunctor ( first )
import Data.ByteArray ( ScrubbedBytes )
import qualified Data.ByteArray as BA
import Data.Text ( Text )
import qualified Data.Text as T
import Prelude

-- | [@scrypt@ identity](https://github.com/C2SP/C2SP/blob/91935d7157cb3860351ffebbad1e6f6153e8efc8/age.md#the-scrypt-recipient-type).
data ScryptIdentity = ScryptIdentity
  { -- | Passphrase.
    siPassphrase :: !Passphrase
  , -- | Maximum work factor permitted for this identity.
    siMaxWorkFactor :: !WorkFactor
  } deriving stock (Show, Eq)

-- | Construct a 'ScryptIdentity' with the default maximum work factor.
--
-- See 'defaultMaxWorkFactor'.
mkScryptIdentity :: Passphrase -> ScryptIdentity
mkScryptIdentity p =
  ScryptIdentity
    { siPassphrase = p
    , siMaxWorkFactor = defaultMaxWorkFactor
    }

-- | [X25519 identity](https://github.com/C2SP/C2SP/blob/91935d7157cb3860351ffebbad1e6f6153e8efc8/age.md#the-x25519-recipient-type).
--
-- Note that this type's 'Eq' instance performs a constant-time equality
-- check.
newtype X25519Identity = X25519Identity
  { unX25519Identity :: Curve25519.SecretKey }
  deriving newtype (Show, Eq)

-- | Construct an 'X25519Identity' from the raw bytes of a Curve25519 secret
-- key.
--
-- If the provided byte string does not have a length of 32 (256 bits),
-- 'Nothing' is returned.
bytesToX25519Identity :: ScrubbedBytes -> Maybe X25519Identity
bytesToX25519Identity =
  (X25519Identity <$>)
    . Crypto.maybeCryptoError
    . Curve25519.secretKey

-- | Get the raw Curve25519 secret key bytes associated with an
-- 'X25519Identity'.
x25519IdentityToBytes :: X25519Identity -> ScrubbedBytes
x25519IdentityToBytes = BA.convert . unX25519Identity

-- | Get the 'X25519Recipient' which corresponds to the given 'X25519Identity'.
toX25519Recipient :: X25519Identity -> X25519Recipient
toX25519Recipient (X25519Identity sk) =
  X25519Recipient (Curve25519.toPublic sk)

-- | Randomly generate a 'X25519Identity'.
generateX25519Identity :: IO X25519Identity
generateX25519Identity = X25519Identity <$> Curve25519.generateSecretKey

x25519IdentityBech32Hrp :: Bech32.HumanReadablePart
x25519IdentityBech32Hrp =
  case Bech32.humanReadablePartFromText "AGE-SECRET-KEY-" of
    Left _ -> error "x25519IdentityBech32Hrp: impossible: \"AGE-SECRET-KEY-\" is an invalid HRP"
    Right hrp -> hrp

-- | Encode an 'X25519Identity' as
-- [Bech32](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki).
--
-- The encoded key always fits within the BIP173 length limit, so this cannot
-- fail.
encodeX25519Identity :: X25519Identity -> Text
encodeX25519Identity i =
  T.toUpper $
    Bech32.encodeLenient
      x25519IdentityBech32Hrp
      (Bech32.dataPartFromBytes . BA.convert $ x25519IdentityToBytes i)

-- | Error decoding an 'X25519Identity' from Bech32.
data DecodeX25519IdentityError
  = -- | Bech32 decoding error.
    DecodeX25519IdentityBech32DecodingError !Bech32.DecodingError
  | -- | Invalid Bech32 human-readable part.
    DecodeX25519IdentityInvalidHumanReadablePartError
      -- | Expected Bech32 human-readable part.
      !Bech32.HumanReadablePart
      -- | Actual Bech32 human-readable part.
      !Bech32.HumanReadablePart
  | -- | Invalid Bech32 data part.
    DecodeX25519IdentityInvalidDataPartError
  | -- | Invalid Curve25519 secret key size.
    DecodeX25519IdentityInvalidSecretKeySizeError
  deriving stock (Show, Eq)

-- | Decode an 'X25519Identity' from
-- [Bech32](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki).
decodeX25519Identity :: Text -> Either DecodeX25519IdentityError X25519Identity
decodeX25519Identity t = do
  (hrp, dp) <- first DecodeX25519IdentityBech32DecodingError (Bech32.decode t)
  when
    (x25519IdentityBech32Hrp /= hrp)
    (Left $ DecodeX25519IdentityInvalidHumanReadablePartError x25519IdentityBech32Hrp hrp)
  dpBs <-
    case Bech32.dataPartToBytes dp of
      Nothing -> Left DecodeX25519IdentityInvalidDataPartError
      Just bs -> Right bs
  case bytesToX25519Identity (BA.convert dpBs) of
    Nothing -> Left DecodeX25519IdentityInvalidSecretKeySizeError
    Just i -> Right i

-- | [X-Wing identity](https://c2sp.org/age@v1.1.0).
--
-- Note that this type's 'Eq' instance performs a constant-time equality check.
newtype XWingIdentity = XWingIdentity
  { unXWingIdentity :: KemDecapKey }
  deriving newtype (Show, Eq)

-- | Construct an 'XWingIdentity' from a hybrid KEM decapsulation key seed.
--
-- If the provided byte string does not have a length of 32, 'Nothing' is
-- returned.
bytesToXWingIdentity :: ScrubbedBytes -> Maybe XWingIdentity
bytesToXWingIdentity = fmap XWingIdentity . bytesToKemDecapKey

-- | Get the raw seed bytes associated with an 'XWingIdentity'.
xWingIdentityToBytes :: XWingIdentity -> ScrubbedBytes
xWingIdentityToBytes = kemDecapKeyToBytes . unXWingIdentity

-- | Get the 'XWingRecipient' which corresponds to the given 'XWingIdentity'.
toXWingRecipient :: XWingIdentity -> XWingRecipient
toXWingRecipient (XWingIdentity dk) = XWingRecipient (kemDecapToEncap dk)

-- | Randomly generate an 'XWingIdentity'.
generateXWingIdentity :: IO XWingIdentity
generateXWingIdentity = XWingIdentity . fst <$> generateKemKeyPair

-- | Bech32 human-readable part for an 'XWingIdentity'.
xWingIdentityBech32Hrp :: Bech32.HumanReadablePart
xWingIdentityBech32Hrp =
  case Bech32.humanReadablePartFromText "AGE-SECRET-KEY-PQ-" of
    Left _ -> error "xWingIdentityBech32Hrp: impossible: \"AGE-SECRET-KEY-PQ-\" is an invalid HRP"
    Right hrp -> hrp

-- | Encode an 'XWingIdentity' as
-- [Bech32](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki).
--
-- The encoded key always fits within the BIP173 length limit, so this cannot
-- fail.
encodeXWingIdentity :: XWingIdentity -> Text
encodeXWingIdentity i =
  T.toUpper $
    Bech32.encodeLenient
      xWingIdentityBech32Hrp
      (Bech32.dataPartFromBytes . BA.convert $ xWingIdentityToBytes i)

-- | Error decoding an 'XWingIdentity' from Bech32.
data DecodeXWingIdentityError
  = -- | Bech32 decoding error.
    DecodeXWingIdentityBech32DecodingError !Bech32.DecodingError
  | -- | Invalid Bech32 human-readable part.
    DecodeXWingIdentityInvalidHumanReadablePartError
      -- | Expected Bech32 human-readable part.
      !Bech32.HumanReadablePart
      -- | Actual Bech32 human-readable part.
      !Bech32.HumanReadablePart
  | -- | Invalid Bech32 data part.
    DecodeXWingIdentityInvalidDataPartError
  | -- | Invalid hybrid KEM decapsulation key seed size.
    DecodeXWingIdentityInvalidSeedSizeError
  deriving stock (Show, Eq)

-- | Decode an 'XWingIdentity' from
-- [Bech32](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki).
decodeXWingIdentity :: Text -> Either DecodeXWingIdentityError XWingIdentity
decodeXWingIdentity t = do
  (hrp, dp) <- first DecodeXWingIdentityBech32DecodingError (Bech32.decode t)
  when
    (xWingIdentityBech32Hrp /= hrp)
    (Left $ DecodeXWingIdentityInvalidHumanReadablePartError xWingIdentityBech32Hrp hrp)
  dpBs <-
    case Bech32.dataPartToBytes dp of
      Nothing -> Left DecodeXWingIdentityInvalidDataPartError
      Just bs -> Right bs
  case bytesToXWingIdentity (BA.convert dpBs) of
    Nothing -> Left DecodeXWingIdentityInvalidSeedSizeError
    Just i -> Right i

-- | age identity.
data Identity
  = -- | @scrypt@ identity.
    IdentityScrypt !ScryptIdentity
  | -- | X25519 identity.
    IdentityX25519 !X25519Identity
  | -- | X-Wing identity.
    IdentityXWing !XWingIdentity
  deriving stock (Show, Eq)
