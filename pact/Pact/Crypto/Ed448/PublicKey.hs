module Pact.Crypto.Ed448.PublicKey
(
  digestEd448PubKey
)
where

import Control.Monad (unless)
import Data.ByteString as BS
import Data.Text as T
import Data.Text.Encoding as T
import qualified Data.ByteArray as BA
import qualified Crypto.Hash as Crypto

import Data.Base16.Types as B16
import Data.ByteString.Base16 as B16

digestEd448PubKey' :: BS.ByteString -> BS.ByteString
digestEd448PubKey'  = BA.convert . Crypto.hashWith Crypto.Blake2b_256

digestEd448PubKey :: T.Text -> Either T.Text T.Text
digestEd448PubKey pk = do
  raw <- decodeBase16Untyped (T.encodeUtf8 pk)
  unless (BS.length raw == 114) $ Left "Key Length"
  pure $ (B16.extractBase16 . B16.encodeBase16 . digestEd448PubKey') raw