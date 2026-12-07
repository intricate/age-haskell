module Test.Crypto.Age.Internal.MlKem768X25519.Kem.Gen
  ( genSeed
  , genRandomnessBytes
  ) where

import Crypto.Age.Internal.MlKem768X25519.Kem ( decapKeySize, randomnessSize )
import Data.ByteString ( ByteString )
import Hedgehog ( Gen )
import qualified Hedgehog.Gen as Gen
import qualified Hedgehog.Range as Range

-- | Generate a 'Crypto.Age.Internal.MlKem768X25519.Kem.KemDecapKey' seed.
genSeed :: Gen ByteString
genSeed = Gen.bytes (Range.singleton decapKeySize)

-- | Generate bytes for a 'Crypto.Age.Internal.MlKem768X25519.Kem.KemRandomness'.
genRandomnessBytes :: Gen ByteString
genRandomnessBytes = Gen.bytes (Range.singleton randomnessSize)
