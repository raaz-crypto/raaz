-- | Entropy based on `/dev/urandom`.
module Entropy( getEntropy, entropySource ) where

import System.IO
import Raaz.Core



-- | The name of the source from which entropy is gathered. For
-- information purposes only.
entropySource :: String
entropySource = "/dev/urandom(generic posix)"

-- | Get random bytes from the system. Do not over use this function
-- as it is meant to be used by a PRG. This function reads bytes from
-- '/dev/urandom'.
--
-- Uses hGetBufExactly so that a short read or an error is raised as
-- an exception instead of leaving part of the buffer uninitialised.
getEntropy ::  BYTES Int -> Ptr Word8 -> IO (BYTES Int)
getEntropy l ptr = withBinaryFile "/dev/urandom" ReadMode
                   $ \ hand -> hGetBufExactly hand (unsafeRawPtr ptr) bytes >> pure l
  where BYTES bytes = inBytes l
