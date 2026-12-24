{-# LANGUAGE ForeignFunctionInterface         #-}
-- | Entropy based on the getrandom system call on Linux.
module Entropy( getEntropy, entropySource ) where

import Foreign.C             ( CLong(..) )
import Foreign.Ptr           ( plusPtr )

import Raaz.Core.Prelude
import Raaz.Core.Types
import Raaz.Core.Types.Internal

# include <unistd.h>
# include <sys/syscall.h>


-- | The name of the source from which entropy is gathered. For
-- information purposes only.
entropySource :: String
entropySource = "getrandom(linux)"

-- | The getrandom system call.
foreign import ccall unsafe
  "syscall"
  c_syscall :: CLong
            -> Ptr Word8    -- Message
            -> BYTES Int    -- number of bytes to be read.
            -> Int          -- flags
            -> IO (BYTES Int)

sysGETRANDOM :: CLong
sysGETRANDOM = #const SYS_getrandom

-- | Get random bytes from using the @getrandom@ system call on
-- linux. This is only used to seed the PRG and not intended for call
-- by others.
--
-- The syscall may return fewer bytes than requested (or -1 on error
-- such as EINTR), so we keep reading until the buffer is full or
-- fail otherwise. Silently accepting a short read would leave part
-- of the caller's buffer uninitialised.
getEntropy :: BYTES Int -> Ptr Word8 -> IO (BYTES Int)
getEntropy l@(BYTES n) ptr = fill (0 :: Int)
  where fill done
          | done >= n = pure l
          | otherwise = do
              r <- c_syscall sysGETRANDOM (ptr `plusPtr` done) (BYTES (n - done)) 0
              if r < 0
                then fail "getrandom: system call failed"
                else fill (done + unBYTES r)
