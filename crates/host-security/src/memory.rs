use crate::{Result, random_bytes};
use std::marker::PhantomData;
use std::ptr::NonNull;
use std::rc::Rc;
use zeroize::Zeroize;

/// Volatile-zero a secret byte slice using `zeroize::Zeroize` (immune to DSE).
pub fn zeroize_slice(bytes: &mut [u8]) {
    bytes.zeroize();
}

/// Locked, non-dumpable allocation. Intentionally neither Debug nor Clone.
pub struct LockedBytes {
    address: NonNull<u8>,
    used: usize,
    capacity: usize,
    _single_thread: PhantomData<Rc<()>>,
}
impl LockedBytes {
    pub fn new(length: usize) -> Result<Self> {
        if length == 0 || length > 7340040 {
            return Err("invalid locked buffer length".into());
        }
        let capacity = (length + 4095) & !4095;
        // SAFETY: bounded anonymous mapping, no file offset or external pointer.
        let pointer = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                capacity,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if pointer == libc::MAP_FAILED {
            return Err("locked buffer mmap failed".into());
        }
        let Some(address) = NonNull::new(pointer.cast()) else {
            // SAFETY: successful mapping at zero must still be unmapped.
            unsafe {
                libc::munmap(pointer, capacity);
            }
            return Err("locked buffer address zero".into());
        };
        // SAFETY: exact live mapping, verified before constructing Self so failure
        // unmaps directly without faulting untouched pages in Drop::wipe.
        if unsafe { libc::mlock(pointer, capacity) } != 0 {
            // SAFETY: unmaps the freshly created anonymous mapping on mlock failure.
            unsafe {
                libc::munmap(pointer, capacity);
            }
            return Err("cannot lock sensitive memory".into());
        }
        // SAFETY: same live mapping; exclude from dumps and wipe across fork.
        let dontdump_ok = unsafe { libc::madvise(pointer, capacity, libc::MADV_DONTDUMP) } == 0;
        // SAFETY: same live mapping; clear pages in any forked child.
        let wipefork_ok = unsafe { libc::madvise(pointer, capacity, libc::MADV_WIPEONFORK) } == 0;
        if !dontdump_ok || !wipefork_ok {
            // SAFETY: unlocks and unmaps the owned mapping on madvise failure.
            unsafe {
                libc::munlock(pointer, capacity);
                libc::munmap(pointer, capacity);
            }
            return Err("cannot harden sensitive memory".into());
        }
        Ok(Self {
            address,
            used: length,
            capacity,
            _single_thread: PhantomData,
        })
    }
    pub fn random_key() -> Result<Self> {
        let mut key = Self::new(32)?;
        random_bytes(key.bytes_mut())?;
        Ok(key)
    }
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: immutable borrow of the owned mapping over initialized bytes.
        unsafe { std::slice::from_raw_parts(self.address.as_ptr(), self.used) }
    }
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: exclusive borrow, no shared alias or external mapping owner.
        unsafe { std::slice::from_raw_parts_mut(self.address.as_ptr(), self.used) }
    }
    pub fn wipe(&mut self) {
        // SAFETY: entire mapping is writable, uniquely owned and still live.
        unsafe { std::slice::from_raw_parts_mut(self.address.as_ptr(), self.capacity) }.zeroize();
    }
}
impl Drop for LockedBytes {
    fn drop(&mut self) {
        self.wipe();
        // SAFETY: wiping precedes unlock/unmap; exact owned base and length.
        unsafe {
            libc::munlock(self.address.as_ptr().cast(), self.capacity);
            libc::munmap(self.address.as_ptr().cast(), self.capacity);
        }
    }
}

/// Non-dumpable, zero-on-drop anonymous buffer for large payloads inside
/// swap-disabled (`memory.swap.max == 0`) cgroups where RLIMIT_MEMLOCK (8 MiB)
/// prevents locking the full buffer. Intentionally neither Debug nor Clone.
pub struct PrivateBytes {
    address: NonNull<u8>,
    used: usize,
    capacity: usize,
    _single_thread: PhantomData<Rc<()>>,
}
impl PrivateBytes {
    pub const MAX_LENGTH: usize = 100_663_304;
    pub fn new(length: usize) -> Result<Self> {
        if length == 0 || length > Self::MAX_LENGTH {
            return Err("invalid private buffer length".into());
        }
        let capacity = (length + 4095) & !4095;
        // SAFETY: bounded anonymous mapping, no file offset or external pointer.
        let pointer = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                capacity,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if pointer == libc::MAP_FAILED {
            return Err("private buffer mmap failed".into());
        }
        let Some(address) = NonNull::new(pointer.cast()) else {
            // SAFETY: successful mapping at zero must still be unmapped.
            unsafe {
                libc::munmap(pointer, capacity);
            }
            return Err("private buffer address zero".into());
        };
        // SAFETY: live mapping; exclude from dumps before constructing Self so error paths
        // unmap directly without faulting demand-zero pages.
        let dontdump_ok = unsafe { libc::madvise(pointer, capacity, libc::MADV_DONTDUMP) } == 0;
        // SAFETY: same live mapping; clear pages in any forked child.
        let wipefork_ok = unsafe { libc::madvise(pointer, capacity, libc::MADV_WIPEONFORK) } == 0;
        if !dontdump_ok || !wipefork_ok {
            // SAFETY: unmaps the owned mapping on madvise failure.
            unsafe {
                libc::munmap(pointer, capacity);
            }
            return Err("cannot harden private memory".into());
        }
        Ok(Self {
            address,
            used: length,
            capacity,
            _single_thread: PhantomData,
        })
    }
    pub fn bytes(&self) -> &[u8] {
        // SAFETY: immutable borrow of the owned mapping over initialized bytes.
        unsafe { std::slice::from_raw_parts(self.address.as_ptr(), self.used) }
    }
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: exclusive borrow, no shared alias or external mapping owner.
        unsafe { std::slice::from_raw_parts_mut(self.address.as_ptr(), self.used) }
    }
    pub fn wipe(&mut self) {
        // SAFETY: entire mapping is writable, uniquely owned and still live.
        unsafe { std::slice::from_raw_parts_mut(self.address.as_ptr(), self.capacity) }.zeroize();
    }
}
impl Drop for PrivateBytes {
    fn drop(&mut self) {
        self.wipe();
        // SAFETY: wiping precedes unmap; exact owned base and capacity.
        unsafe {
            libc::munmap(self.address.as_ptr().cast(), self.capacity);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn locked_pages_are_zeroed_before_release() {
        let mut key = LockedBytes::random_key().unwrap();
        assert!(key.bytes().iter().any(|&b| b != 0));
        key.wipe();
        assert!(key.bytes().iter().all(|&b| b == 0));
        assert!(LockedBytes::new(0).is_err());
        assert!(LockedBytes::new(7340041).is_err());
    }
    #[test]
    fn private_pages_enforce_bounds_and_wipe() {
        let mut buf = PrivateBytes::new(8192).unwrap();
        buf.bytes_mut().fill(0xa5);
        buf.wipe();
        assert!(buf.bytes().iter().all(|&b| b == 0));
        assert!(PrivateBytes::new(0).is_err());
        assert!(PrivateBytes::new(PrivateBytes::MAX_LENGTH + 1).is_err());
    }
}
