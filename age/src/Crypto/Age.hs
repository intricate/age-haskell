-- | This module is the recommended entry point for this library.
module Crypto.Age
  ( -- * Encryption
    -- ** Buffered
    encrypt
  , encryptLazy
    -- ** Streaming
  , conduitEncrypt
  , conduitEncryptEither
  , sinkEncrypt
  , sinkEncryptEither
    -- ** Errors
  , EncryptError (..)

    -- * Decryption
    -- ** Buffered
  , decrypt
  , decryptLazy
    -- ** Streaming
  , conduitDecrypt
  , conduitDecryptEither
  , sinkDecrypt
  , sinkDecryptEither
    -- ** Errors
  , DecryptError (..)

    -- * ASCII armor
    -- ** Encoding
  , ArmorError (..)
  , conduitArmor
    -- ** Decoding
  , UnarmorError (..)
  , conduitUnarmor

    -- * Identity
  , Identity (..)
    -- ** @scrypt@
  , ScryptIdentity (..)
  , mkScryptIdentity
    -- ** X25519
  , X25519Identity (..)
    -- *** Construction
  , generateX25519Identity
  , toX25519Recipient
    -- *** Encoding
  , bytesToX25519Identity
  , x25519IdentityToBytes
  , encodeX25519Identity
  , decodeX25519Identity
  , DecodeX25519IdentityError (..)
    -- ** X-Wing
  , XWingIdentity (..)
    -- *** Construction
  , generateXWingIdentity
  , toXWingRecipient
    -- *** Encoding
  , bytesToXWingIdentity
  , xWingIdentityToBytes
  , encodeXWingIdentity
  , decodeXWingIdentity
  , DecodeXWingIdentityError (..)

    -- * Recipient
  , Recipients (..)
    -- ** @scrypt@
  , ScryptRecipient (..)
  , mkScryptRecipient
    -- ** X25519
  , X25519Recipient (..)
  , bytesToX25519Recipient
  , x25519RecipientToBytes
  , encodeX25519Recipient
  , decodeX25519Recipient
  , DecodeX25519RecipientError (..)
    -- ** X-Wing
  , XWingRecipient (..)
  , bytesToXWingRecipient
  , xWingRecipientToBytes
  , encodeXWingRecipient
  , decodeXWingRecipient
  , DecodeXWingRecipientError (..)

    -- * @scrypt@ parameters
  , Passphrase (Passphrase)
  , mkPassphrase
  , WorkFactor (WorkFactor)
  , mkWorkFactor
  , defaultWorkFactor
  , defaultMaxWorkFactor
  ) where

import Crypto.Age.Armor
  ( ArmorError (..), UnarmorError (..), conduitArmor, conduitUnarmor )
import Crypto.Age.Buffered ( decrypt, decryptLazy, encrypt, encryptLazy )
import Crypto.Age.Conduit
  ( DecryptError (..)
  , EncryptError (..)
  , conduitDecrypt
  , conduitDecryptEither
  , conduitEncrypt
  , conduitEncryptEither
  , sinkDecrypt
  , sinkDecryptEither
  , sinkEncrypt
  , sinkEncryptEither
  )
import Crypto.Age.Identity
  ( DecodeX25519IdentityError (..)
  , DecodeXWingIdentityError (..)
  , Identity (..)
  , ScryptIdentity (..)
  , X25519Identity (..)
  , XWingIdentity (..)
  , bytesToX25519Identity
  , bytesToXWingIdentity
  , decodeX25519Identity
  , decodeXWingIdentity
  , encodeX25519Identity
  , encodeXWingIdentity
  , generateX25519Identity
  , generateXWingIdentity
  , mkScryptIdentity
  , toX25519Recipient
  , toXWingRecipient
  , x25519IdentityToBytes
  , xWingIdentityToBytes
  )
import Crypto.Age.Recipient
  ( DecodeX25519RecipientError (..)
  , DecodeXWingRecipientError (..)
  , Recipients (..)
  , ScryptRecipient (..)
  , X25519Recipient (..)
  , XWingRecipient (..)
  , bytesToX25519Recipient
  , bytesToXWingRecipient
  , decodeX25519Recipient
  , decodeXWingRecipient
  , encodeX25519Recipient
  , encodeXWingRecipient
  , mkScryptRecipient
  , x25519RecipientToBytes
  , xWingRecipientToBytes
  )
import Crypto.Age.Scrypt
  ( Passphrase (Passphrase)
  , WorkFactor (WorkFactor)
  , defaultMaxWorkFactor
  , defaultWorkFactor
  , mkPassphrase
  , mkWorkFactor
  )
