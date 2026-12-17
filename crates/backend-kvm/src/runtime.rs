//! Single-threaded development runner, not a secure analysis worker.
//! Only compiled-in synthetic code and hash-pinned Linux fixtures are accepted.
use kvm_bindings::{
    CpuId, KVM_MAX_CPUID_ENTRIES, kvm_cpuid_entry2, kvm_pit_config, kvm_regs, kvm_segment,
    kvm_userspace_memory_region,
};
use kvm_ioctls::{Cap, Kvm, VcpuExit, VcpuFd, VmFd};
use sha2::{Digest, Sha256};
use std::fmt::Display;
use std::fs::File;
use std::io::Read;
use std::io::Write;
use std::marker::PhantomData;
use std::os::fd::AsRawFd;
use std::ptr::NonNull;
use std::rc::Rc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use vm_core::{GuestRange, Lifecycle, State};

mod block;
mod display;
mod intake;
mod net;
mod wine_page;
mod fixtures {
    include!("fixture_hashes.rs");
    include!("analysis_hash.rs");
    include!("gui_hash.rs");
    include!("wine_hash.rs");
    include!("wow_hash.rs");
    include!("download_hash.rs");
}
type Result<T> = std::result::Result<T, String>;
pub const WOW_KERNEL: &str = fixtures::WOW_KERNEL_SHA256;
pub const WOW_INITRD: &str = fixtures::WOW_INITRD_SHA256;
pub const WINE_KERNEL: &str = fixtures::WINE_KERNEL_SHA256;
pub const WINE_INITRD: &str = fixtures::WINE_INITRD_SHA256;
pub const GUI_KERNEL: &str = fixtures::GUI_KERNEL_SHA256;
pub const GUI_INITRD: &str = fixtures::GUI_INITRD_SHA256;
pub const ANALYSIS_PROBE: &str = fixtures::PROBE_SHA256;
pub const ANALYSIS_KERNEL: &str = fixtures::DISK_KERNEL_SHA256;
pub const DOWNLOAD_INITRD: &str = fixtures::DOWNLOAD_SHA256;
pub const NET_KERNEL: &str = fixtures::NET_KERNEL_SHA256;
pub const ANALYSIS_INITRD: &str = fixtures::ANALYSIS_SHA256;
pub const DEFAULT_RAM_MIB: u32 = fixtures::DEFAULT_RAM_MIB;
const MAX_RAM_SIZE: usize = 512 * 1024 * 1024;
const MAX_CONSOLE: usize = 64 * 1024;
const MAX_EXITS: u64 = 2_000_000;
const HELLO: &str = "VM_STAGE2_SYNTHETIC_OK\n";
const BOOT_PARAMS: u64 = 0x7000;
const CMDLINE: u64 = 0x20000;
const KERNEL_LOAD: u64 = 0x200000;
const COMMAND_LINE: &[u8] = b"console=ttyS0,115200 earlycon=uart8250,io,0x3f8,115200n8 nokaslr noapic acpi=off pci=off nomodeset nosmp reboot=t panic=1 rdinit=/init lpj=1000000 random.trust_cpu=on 8250.nr_uarts=1\0";

fn checked<T, E: Display>(result: std::result::Result<T, E>, name: &str) -> Result<T> {
    result.map_err(|error| format!("{name}: {error}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Demo {
    Hello,
    PauseResume,
    Timeout,
    SetupFailure,
    UnsupportedMmio,
    ConsoleBudget,
    GuardHang,
    GuardMemoryPressure,
    Linux,
    Analysis,
    MockNet,
    /// Download VM: mock-net kernel, download image with the in-guest TLS client.
    Download,
    Gui,
    Wine,
    Wow,
}

#[derive(Debug)]
pub struct DemoReport {
    pub success: bool,
    pub stop_reason: String,
    pub console: String,
    pub exits: u64,
    pub elapsed: Duration,
    pub transitions: Vec<State>,
}

/// Owns anonymous guest memory; no slices or raw addresses escape this module.
/// !Send/!Sync keeps writes, KVM_RUN and teardown on the creating thread.
struct GuestRam {
    address: Option<NonNull<libc::c_void>>,
    length: usize,
    _single_thread: PhantomData<Rc<()>>,
}

impl GuestRam {
    fn new(length: usize) -> Result<Self> {
        if length == 0 || !length.is_multiple_of(4096) || length > MAX_RAM_SIZE {
            return Err("invalid page-aligned RAM size".into());
        }
        // SAFETY: anonymous mapping, no file backing, nonzero bounded length.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                length,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if address == libc::MAP_FAILED {
            return Err(format!("mmap: {}", std::io::Error::last_os_error()));
        }
        let memory = Self {
            address: NonNull::new(address),
            length,
            _single_thread: PhantomData,
        };
        if memory.address.is_none() {
            // SAFETY: address zero is still the successful mmap base here.
            unsafe {
                libc::munmap(address, length);
            }
            return Err("mmap unexpectedly returned address zero".into());
        }
        // SAFETY: this object owns the live mapping over exactly length bytes.
        if unsafe { libc::madvise(address, length, libc::MADV_DONTDUMP) } != 0 {
            return Err(format!(
                "MADV_DONTDUMP: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(memory)
    }

    fn read_exact(&self, address: u64, dst: &mut [u8]) -> Result<()> {
        let range = checked(GuestRange::new(0, self.length as u64), "RAM range")?;
        let offset = checked(
            range.checked_offset(address, dst.len() as u64),
            "guest read",
        )?;
        let source = self.address.ok_or("RAM already released")?;
        // SAFETY: bounds checked above, mapping is owned, single vCPU is outside KVM_RUN.
        unsafe {
            std::ptr::copy_nonoverlapping(
                source.as_ptr().cast::<u8>().add(offset as usize),
                dst.as_mut_ptr(),
                dst.len(),
            );
        }
        Ok(())
    }

    fn write(&mut self, address: u64, bytes: &[u8]) -> Result<()> {
        self.writable(address, bytes.len())?.copy_from_slice(bytes);
        Ok(())
    }

    fn writable(&mut self, address: u64, len: usize) -> Result<&mut [u8]> {
        let range = checked(GuestRange::new(0, self.length as u64), "RAM range")?;
        let offset = checked(range.checked_offset(address, len as u64), "guest write")?;
        let base = self.address.ok_or("RAM already released")?;
        // SAFETY: the checked region is inside the initialized anonymous mapping.
        // The exclusive borrow prevents release or re-entry into KVM_RUN.
        Ok(unsafe {
            std::slice::from_raw_parts_mut(base.as_ptr().cast::<u8>().add(offset as usize), len)
        })
    }

    fn release(&mut self) -> Result<()> {
        if let Some(address) = self.address {
            // SAFETY: exact mmap base/length, called after all KVM FDs close.
            if unsafe { libc::munmap(address.as_ptr(), self.length) } != 0 {
                return Err(format!("munmap: {}", std::io::Error::last_os_error()));
            }
            self.address = None;
        }
        Ok(())
    }
}

impl Drop for GuestRam {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            eprintln!("guest RAM cleanup failed: {error}");
        }
    }
}

// Declaration order ensures vCPU and VM are destroyed before RAM on all paths.
struct Machine {
    vcpu: VcpuFd,
    vm: VmFd,
    memory: GuestRam,
    _kvm: Kvm,
}

impl Machine {
    fn new(linux: bool, ram_mib: u32) -> Result<Self> {
        if !(8..=512).contains(&ram_mib) {
            return Err("guest RAM must be between 8 and 512 MiB".into());
        }
        let ram_size = ram_mib as usize * 1024 * 1024;
        let kvm = checked(Kvm::new(), "open KVM")?;
        if kvm.get_api_version() != 12 {
            return Err("KVM API 12 required".into());
        }
        let mut capabilities = vec![Cap::UserMemory, Cap::ExtCpuid];
        if linux {
            capabilities.extend([
                Cap::Irqchip,
                Cap::Pit2,
                Cap::SetTssAddr,
                Cap::SetIdentityMapAddr,
            ]);
        }
        for capability in capabilities {
            if !kvm.check_extension(capability) {
                return Err(format!("missing KVM capability: {capability:?}"));
            }
        }
        // Local declaration order also handles partially constructed failures.
        let memory = GuestRam::new(ram_size)?;
        let vm = checked(kvm.create_vm(), "create VM")?;
        let region = kvm_userspace_memory_region {
            slot: 0,
            guest_phys_addr: 0,
            memory_size: ram_size as u64,
            userspace_addr: memory.address.expect("live RAM").as_ptr() as u64,
            flags: 0,
        };
        // SAFETY: page-aligned, disjoint single slot; mapping stays alive until
        // all vCPU/VM descriptors close. No concurrent mutable host references.
        checked(unsafe { vm.set_user_memory_region(region) }, "register RAM")?;
        if linux {
            checked(vm.set_tss_address(0xfffbd000), "set TSS")?;
            checked(vm.set_identity_map_address(0xfffbc000), "identity map")?;
            checked(vm.create_irq_chip(), "create irqchip")?;
            checked(
                vm.create_pit2(kvm_pit_config {
                    flags: 1,
                    ..Default::default()
                }),
                "create PIT",
            )?;
        }
        let vcpu = checked(vm.create_vcpu(0), "create vCPU")?;
        let mut cpuid = checked(
            kvm.get_supported_cpuid(KVM_MAX_CPUID_ENTRIES),
            "supported CPUID",
        )?;
        sanitize_cpuid(&mut cpuid)?;
        checked(vcpu.set_cpuid2(&cpuid), "set CPUID")?;
        Ok(Self {
            vcpu,
            vm,
            memory,
            _kvm: kvm,
        })
    }

    fn cleanup(self) -> Result<()> {
        let Self {
            vcpu,
            vm,
            mut memory,
            _kvm: kvm,
        } = self;
        drop(vcpu);
        drop(vm);
        let result = memory.release();
        drop(kvm);
        result
    }

    fn load_synthetic(&mut self, kind: Demo) -> Result<()> {
        let code = synthetic_code(kind);
        self.memory.write(0x1000, &code)?;
        let mut sregs = checked(self.vcpu.get_sregs(), "get synthetic sregs")?;
        sregs.cs.base = 0;
        sregs.cs.selector = 0;
        if kind == Demo::UnsupportedMmio {
            // A flat 32-bit data segment reaches the unregistered address.
            // Real-mode segment limits would raise #GP before any MMIO exit.
            sregs.cs = flat_segment(0x10, true);
            let data = flat_segment(0x18, false);
            sregs.ds = data;
            sregs.es = data;
            sregs.fs = data;
            sregs.gs = data;
            sregs.ss = data;
            sregs.cr0 = 0x11;
        }
        checked(self.vcpu.set_sregs(&sregs), "set synthetic sregs")?;
        checked(
            self.vcpu.set_regs(&kvm_regs {
                rip: 0x1000,
                rflags: 2,
                ..Default::default()
            }),
            "set synthetic regs",
        )
    }

    fn load_linux(&mut self, protected: bool, kind: Demo) -> Result<()> {
        let (kernel_hash, initrd_hash, limit_mib) = match kind {
            Demo::Linux => (fixtures::KERNEL_SHA256, fixtures::INITRAMFS_SHA256, 24),
            Demo::Analysis => (ANALYSIS_KERNEL, ANALYSIS_INITRD, 24),
            Demo::MockNet => (NET_KERNEL, ANALYSIS_INITRD, 24),
            Demo::Download => (NET_KERNEL, DOWNLOAD_INITRD, 24),
            Demo::Gui => (GUI_KERNEL, GUI_INITRD, 24),
            Demo::Wine => (WINE_KERNEL, WINE_INITRD, 32),
            Demo::Wow => (WOW_KERNEL, WOW_INITRD, 48),
            _ => return Err("invalid Linux boot mode".into()),
        };
        let root = if protected {
            std::path::PathBuf::from("/fixtures")
        } else {
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guest/minimal-linux/artifacts")
        };
        let kernel = read_verified(&root.join("vmlinuz"), kernel_hash, 32 * 1024 * 1024)?;
        let name = if kind == Demo::Linux {
            "initramfs.cpio.gz"
        } else {
            "initramfs.cpio.xz"
        };
        let initrd = Fixture::open(&root.join(name), limit_mib * 1024 * 1024)?;
        let (payload, params, initrd_address) =
            linux_layout(&kernel, initrd.len, self.memory.length)?;
        // Verify the actual guest bytes before the first KVM_RUN. A failed
        // load drops the whole machine without starting the vCPU.
        let destination = self.memory.writable(initrd_address, initrd.len)?;
        initrd.verify_into(destination, initrd_hash)?;
        self.memory.write(KERNEL_LOAD, payload)?;
        self.memory.write(BOOT_PARAMS, &params)?;
        let suffix: &[u8] = match kind {
            Demo::Linux => b"",
            Demo::MockNet | Demo::Download => b" virtio_mmio.device=512@0xd0000000:5 virtio_mmio.device=512@0xd0001000:6\0",
            _ => b" virtio_mmio.device=512@0xd0000000:5 video=vfb:160x96M-8 vfb.videomemorysize=16384\0",
        };
        self.memory.write(CMDLINE, COMMAND_LINE)?;
        if !suffix.is_empty() {
            let prefix_len = COMMAND_LINE.len() - 1;
            if prefix_len + suffix.len() > le32(&kernel, 0x238) as usize {
                return Err("kernel cmdline budget".into());
            }
            self.memory.write(CMDLINE + prefix_len as u64, suffix)?;
        }
        let gdt = [0u64, 0, 0x00cf9a000000ffff, 0x00cf92000000ffff];
        let gdt: Vec<u8> = gdt.into_iter().flat_map(u64::to_le_bytes).collect();
        self.memory.write(0x500, &gdt)?;
        let mut sregs = checked(self.vcpu.get_sregs(), "get Linux sregs")?;
        sregs.cs = flat_segment(0x10, true);
        let data = flat_segment(0x18, false);
        sregs.ds = data;
        sregs.es = data;
        sregs.fs = data;
        sregs.gs = data;
        sregs.ss = data;
        sregs.gdt.base = 0x500;
        sregs.gdt.limit = 31;
        sregs.cr0 = 0x11; // protected mode, paging off, ET set
        sregs.cr3 = 0;
        sregs.cr4 = 0;
        sregs.efer = 0;
        checked(self.vcpu.set_sregs(&sregs), "set Linux sregs")?;
        checked(
            self.vcpu.set_regs(&kvm_regs {
                rip: KERNEL_LOAD,
                rsi: BOOT_PARAMS,
                rsp: 0x8ff0,
                rflags: 2,
                ..Default::default()
            }),
            "set Linux regs",
        )
    }
}

fn flat_segment(selector: u16, code: bool) -> kvm_segment {
    kvm_segment {
        base: 0,
        limit: 0xffff_ffff,
        selector,
        type_: if code { 11 } else { 3 },
        present: 1,
        dpl: 0,
        db: 1,
        s: 1,
        l: 0,
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    }
}

fn synthetic_code(kind: Demo) -> Vec<u8> {
    if kind == Demo::UnsupportedMmio {
        return vec![0xa1, 0, 0, 0, 0x40, 0xf4];
    }
    if kind == Demo::ConsoleBudget {
        return vec![0xba, 0xe9, 0, 0xb0, b'A', 0xee, 0xeb, 0xfd];
    }
    if matches!(
        kind,
        Demo::Timeout | Demo::GuardHang | Demo::GuardMemoryPressure
    ) {
        return vec![0xeb, 0xfe];
    }
    let mut code = vec![0xba, 0xe9, 0]; // mov dx,0xe9 (16-bit mode)
    for byte in HELLO.bytes() {
        code.extend([0xb0, byte, 0xee]);
    }
    if kind == Demo::PauseResume {
        code.extend([0xba, 0xf4, 0, 0xb0, 1, 0xee]);
    }
    code.push(0xf4); // hlt
    code
}

struct Fixture {
    file: File,
    len: usize,
}

impl Fixture {
    fn open(path: &std::path::Path, limit: usize) -> Result<Self> {
        let file = checked(
            File::open(path),
            "open fixed fixture (run tools/prepare_guest.py first)",
        )?;
        let metadata = checked(file.metadata(), "fixture metadata")?;
        if !metadata.is_file() || metadata.len() == 0 || metadata.len() > limit as u64 {
            return Err("fixture size or type".into());
        }
        Ok(Self {
            file,
            len: metadata.len() as usize,
        })
    }

    fn verify_into(mut self, dst: &mut [u8], digest: &str) -> Result<()> {
        if dst.len() != self.len {
            return Err("fixture destination size".into());
        }
        checked(self.file.read_exact(dst), "read fixture")?;
        if checked(self.file.read(&mut [0]), "check fixture EOF")? != 0 {
            return Err("fixture grew during load".into());
        }
        if format!("{:x}", Sha256::digest(dst)) != digest {
            return Err("fixture SHA-256 mismatch".into());
        }
        Ok(())
    }
}

fn read_verified(path: &std::path::Path, digest: &str, limit: usize) -> Result<Vec<u8>> {
    let fixture = Fixture::open(path, limit)?;
    let mut bytes = vec![0; fixture.len];
    fixture.verify_into(&mut bytes, digest)?;
    Ok(bytes)
}

fn le16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}
fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn linux_layout(
    kernel: &[u8],
    initrd_len: usize,
    ram_size: usize,
) -> Result<(&[u8], Vec<u8>, u64)> {
    if kernel.len() < 4096 || &kernel[0x202..0x206] != b"HdrS" || le16(kernel, 0x1fe) != 0xaa55 {
        return Err("invalid bzImage header".into());
    }
    if le16(kernel, 0x206) < 0x20c || kernel[0x234] != 1 || kernel[0x211] & 1 == 0 {
        return Err("requires relocatable, high-loaded Linux boot protocol >= 2.12".into());
    }
    let setup = if kernel[0x1f1] == 0 {
        4
    } else {
        kernel[0x1f1] as usize
    };
    let offset = (setup + 1) * 512;
    let size = le32(kernel, 0x1f4) as usize * 16;
    let payload = kernel
        .get(offset..offset + size)
        .filter(|p| !p.is_empty())
        .ok_or("truncated kernel payload")?;
    let init_size = le32(kernel, 0x260) as u64;
    let alignment = le32(kernel, 0x230) as u64;
    if alignment == 0
        || !alignment.is_power_of_two()
        || !KERNEL_LOAD.is_multiple_of(alignment)
        || init_size < payload.len() as u64
        || initrd_len == 0
        || initrd_len > 48 * 1024 * 1024
    {
        return Err("invalid kernel/initrd size or alignment".into());
    }
    if !(8 * 1024 * 1024..=MAX_RAM_SIZE).contains(&ram_size) || initrd_len >= ram_size {
        return Err("invalid RAM/initrd layout".into());
    }
    let initrd_address = (ram_size as u64 - initrd_len as u64) & !4095;
    if KERNEL_LOAD
        .checked_add(init_size)
        .is_none_or(|end| end > initrd_address)
        || initrd_address + initrd_len as u64 - 1 > le32(kernel, 0x22c) as u64
        || COMMAND_LINE.len() > le32(kernel, 0x238) as usize
    {
        return Err("overlapping or unsupported boot layout".into());
    }
    let mut params = vec![0u8; 4096];
    params[0x1f1..0x290].copy_from_slice(&kernel[0x1f1..0x290]);
    params[0x210] = 0xff;
    put32(&mut params, 0x214, KERNEL_LOAD as u32);
    put32(&mut params, 0x218, initrd_address as u32);
    put32(&mut params, 0x21c, initrd_len as u32);
    put32(&mut params, 0x228, CMDLINE as u32);
    params[0x1e8] = 3;
    for (index, (address, size, kind)) in [
        (0u64, 0x9fc00u64, 1u32),
        (0x9fc00, 0x60400, 2),
        (0x100000, ram_size as u64 - 0x100000, 1),
    ]
    .into_iter()
    .enumerate()
    {
        let offset = 0x2d0 + index * 20;
        params[offset..offset + 8].copy_from_slice(&address.to_le_bytes());
        params[offset + 8..offset + 16].copy_from_slice(&size.to_le_bytes());
        put32(&mut params, offset + 16, kind);
    }
    Ok((payload, params, initrd_address))
}

static TIMED_OUT: AtomicBool = AtomicBool::new(false);
static RUN_LOCK: Mutex<()> = Mutex::new(());
extern "C" fn alarm_handler(_: libc::c_int) {
    TIMED_OUT.store(true, Ordering::Relaxed);
}

/// Process-wide timer: these developer CLI fixtures must run single-threaded.
/// This interrupt timer is not the independent security watchdog of phase 3.
struct Alarm {
    previous: libc::sigaction,
}
impl Alarm {
    fn new(seconds: u32) -> Result<Self> {
        // SAFETY: zero is a valid initial sigaction representation on Linux.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = alarm_handler as *const () as usize;
        // SAFETY: same valid representation for the syscall output buffer.
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: both pointers reference initialized, live sigaction storage.
        if unsafe {
            libc::sigemptyset(&mut action.sa_mask);
            libc::sigaction(libc::SIGALRM, &action, &mut previous)
        } != 0
        {
            return Err(format!("sigaction: {}", std::io::Error::last_os_error()));
        }
        TIMED_OUT.store(false, Ordering::Relaxed);
        let timer = libc::itimerval {
            it_interval: libc::timeval {
                tv_sec: 0,
                tv_usec: 50_000,
            },
            it_value: libc::timeval {
                tv_sec: i64::from(seconds),
                tv_usec: 0,
            },
        };
        // SAFETY: valid initialized itimerval; repeating 50ms interval closes
        // the one-shot SIGALRM race before KVM_RUN entry.
        if unsafe { libc::setitimer(libc::ITIMER_REAL, &timer, std::ptr::null_mut()) } != 0 {
            return Err(format!("setitimer: {}", std::io::Error::last_os_error()));
        }
        Ok(Self { previous })
    }
}
impl Drop for Alarm {
    fn drop(&mut self) {
        let zero = libc::itimerval {
            it_interval: libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
            it_value: libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            },
        };
        // SAFETY: cancel our interval timer and restore the saved sigaction.
        unsafe {
            libc::setitimer(libc::ITIMER_REAL, &zero, std::ptr::null_mut());
            libc::sigaction(libc::SIGALRM, &self.previous, std::ptr::null_mut());
        }
    }
}

#[derive(Default)]
struct Serial {
    registers: [u8; 8],
    divisor: [u8; 2],
    receive: Option<u8>,
    transmit_interrupt: bool,
}
impl Serial {
    fn irq_pending(&self) -> bool {
        self.registers[4] & 8 != 0
            && ((self.registers[1] & 1 != 0 && self.receive.is_some())
                || (self.registers[1] & 2 != 0 && self.transmit_interrupt))
    }
    fn read(&mut self, register: usize) -> u8 {
        match register {
            0 | 1 if self.registers[3] & 0x80 != 0 => self.divisor[register],
            0 if self.registers[3] & 0x80 == 0 => self.receive.take().unwrap_or(0),
            2 => {
                let fifo = if self.registers[2] & 1 != 0 { 0xc0 } else { 0 };
                let reason = if self.registers[1] & 1 != 0 && self.receive.is_some() {
                    4
                } else if self.registers[1] & 2 != 0 && self.transmit_interrupt {
                    self.transmit_interrupt = false;
                    2
                } else {
                    1
                };
                fifo | reason
            }
            5 => 0x60 | u8::from(self.receive.is_some()),
            6 if self.registers[4] & 0x10 != 0 => {
                let mcr = self.registers[4];
                ((mcr & 2) << 3) | ((mcr & 1) << 5) | ((mcr & 4) << 4) | ((mcr & 8) << 4)
            }
            6 => 0xb0,
            other => self.registers[other],
        }
    }
    fn write(&mut self, register: usize, byte: u8) -> Option<u8> {
        if register <= 1 && self.registers[3] & 0x80 != 0 {
            self.divisor[register] = byte;
            return None;
        }
        if register == 1 {
            if byte & 2 != 0 && self.registers[1] & 2 == 0 {
                self.transmit_interrupt = true;
            }
            self.registers[1] = byte & 0x0f;
            return None;
        }
        if register == 0 && self.registers[3] & 0x80 == 0 {
            self.transmit_interrupt = true;
            if self.registers[4] & 0x10 != 0 {
                self.receive = Some(byte);
                return None;
            }
            return Some(byte);
        }
        if register == 2 && byte & 2 != 0 {
            self.receive = None;
        }
        self.registers[register] = byte;
        None
    }
}

fn transition(lifecycle: &mut Lifecycle, trace: &mut Vec<State>, next: State) -> Result<()> {
    checked(lifecycle.transition(next), "lifecycle")?;
    trace.push(next);
    Ok(())
}

/// The caller must use a dedicated single-threaded development process.
/// No arbitrary guest bytes, paths or command line are accepted.
pub fn run_demo(kind: Demo) -> Result<DemoReport> {
    run_inner(kind, false, DEFAULT_RAM_MIB)
}
pub fn run_demo_with_memory(kind: Demo, ram_mib: u32) -> Result<DemoReport> {
    run_inner(kind, false, ram_mib)
}

pub fn run_hardened_demo(kind: Demo) -> Result<DemoReport> {
    if kind == Demo::Wow {
        host_security::prepare_wow_worker()?;
    } else if matches!(kind, Demo::Gui | Demo::Wine) {
        host_security::prepare_gui_worker()?;
    } else {
        host_security::prepare_worker()?;
    }
    // Namespace denial and immutable source tests run before seccomp so that
    // they prove mount isolation independently of the later syscall filter.
    let host_canary =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.state/stage3/canary");
    if File::open(host_canary).is_ok() {
        return Err("host canary unexpectedly visible".into());
    }
    let attempted_write = std::fs::OpenOptions::new()
        .write(true)
        .open("/fixtures/vmlinuz");
    if attempted_write.err().and_then(|e| e.raw_os_error()) != Some(libc::EROFS) {
        return Err("fixture mount is not verifiably read-only".into());
    }
    run_inner(
        kind,
        true,
        match kind {
            Demo::Analysis => fixtures::ANALYSIS_RAM_MIB,
            Demo::MockNet | Demo::Download => fixtures::NET_RAM_MIB,
            Demo::Gui => 64,
            Demo::Wine => 168,
            Demo::Wow => 384,
            _ => DEFAULT_RAM_MIB,
        },
    )
}

fn require_grant(input: &mut impl Read, expected: u8) -> Result<()> {
    let mut message = [0; 2];
    loop {
        match input.read(&mut message) {
            Ok(1) if message[0] == expected => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            _ => return Err("missing or invalid worker authorization".into()),
        }
    }
}

fn run_inner(kind: Demo, protected: bool, ram_mib: u32) -> Result<DemoReport> {
    let _guard = RUN_LOCK
        .try_lock()
        .map_err(|_| "development runner already active")?;
    let threads = checked(
        std::fs::read_dir("/proc/self/task"),
        "inspect process threads",
    )?
    .count();
    if threads != 1 {
        return Err("development runner requires a dedicated single-threaded process".into());
    }
    // SAFETY: geteuid has no pointer parameters and does not change credentials.
    if unsafe { libc::geteuid() } == 0 {
        return Err("development fixtures must run without root".into());
    }
    if kind == Demo::Analysis && (!protected || ram_mib != fixtures::ANALYSIS_RAM_MIB) {
        return Err("analysis requires the isolated fixed RAM fixture".into());
    }
    if matches!(kind, Demo::MockNet | Demo::Download)
        && (!protected || ram_mib != fixtures::NET_RAM_MIB)
    {
        return Err("mock-net requires the isolated fixed RAM fixture".into());
    }
    if kind == Demo::Gui && (!protected || ram_mib != 64) {
        return Err("GUI requires isolated 64 MiB profile".into());
    }
    if kind == Demo::Wine && (!protected || ram_mib != 168) {
        return Err("Wine requires protected profile".into());
    }
    if kind == Demo::Wow && (!protected || ram_mib != 384) {
        return Err("WoW64 requires protected 384 MiB profile".into());
    }
    let is_analysis = matches!(
        kind,
        Demo::Analysis | Demo::MockNet | Demo::Download | Demo::Gui | Demo::Wine | Demo::Wow
    );
    let linux = matches!(
        kind,
        Demo::Linux
            | Demo::Analysis
            | Demo::MockNet
            | Demo::Download
            | Demo::Gui
            | Demo::Wine
            | Demo::Wow
    );
    let mut machine = Machine::new(linux, ram_mib)?;
    if kind == Demo::SetupFailure {
        return Err("injected setup failure after VM/vCPU creation".into());
    }
    if linux {
        machine.load_linux(protected, kind)?;
    } else {
        machine.load_synthetic(kind)?;
    }
    let deadline = match kind {
        Demo::Timeout => 1,
        Demo::Gui | Demo::Wine | Demo::Wow => 600,
        Demo::Analysis | Demo::MockNet | Demo::Download => 55,
        _ => 30,
    };
    let alarm = Alarm::new(deadline)?;
    if protected {
        checked(std::io::stdout().write_all(b"B"), "worker setup channel")?;
        checked(std::io::stdout().flush(), "flush worker setup channel")?;
        require_grant(&mut std::io::stdin(), b'G')?;
        host_security::lock_worker(
            machine.vcpu.as_raw_fd(),
            machine.vm.as_raw_fd(),
            machine._kvm.as_raw_fd(),
        )?;
        checked(std::io::stdout().write_all(b"R"), "worker ready channel")?;
        checked(std::io::stdout().flush(), "flush worker ready channel")?;
        // The watchdog must independently verify the locked process before
        // any guest execution, device requests, or memory pressure fixture.
        require_grant(&mut std::io::stdin(), b'A')?;
        if kind == Demo::GuardMemoryPressure {
            host_security::memory_pressure_for_test()?;
        }
    }
    let start = Instant::now();
    let mut lifecycle = Lifecycle::default();
    let mut trace = vec![State::Created];
    transition(&mut lifecycle, &mut trace, State::Ready)?;
    transition(&mut lifecycle, &mut trace, State::Running)?;
    let mut serial = Serial::default();
    let mut serial_irq = false;
    let mut disk = block::Block::default();
    let mut disk_irq = false;
    let mut net = if matches!(kind, Demo::MockNet | Demo::Download) {
        // The download VM carries a TLS session; it gets a larger frame budget.
        Some(net::Net::from_controller(kind == Demo::Download)?)
    } else {
        None
    };
    let mut net_irq = false;
    let mut transfer = wine_page::Transfer::default();
    let mut intake = intake::Intake::new(match kind {
        Demo::Wow => intake::Mode::Wow,
        Demo::Wine => intake::Mode::Wine,
        Demo::Download => intake::Mode::Download,
        _ => intake::Mode::Standard,
    });
    let mut display =
        matches!(kind, Demo::Analysis | Demo::Gui | Demo::Wine | Demo::Wow).then(|| {
            display::Display::with_frame(if matches!(kind, Demo::Gui | Demo::Wine | Demo::Wow) {
                480 * 320
            } else {
                160 * 96
            })
        });
    let mut console = Vec::new();
    let mut console_overflow = false;
    let mut exits = 0;
    let reason = loop {
        if TIMED_OUT.load(Ordering::Relaxed)
            || start.elapsed() >= Duration::from_secs(deadline as u64)
        {
            break "deadline".to_string();
        }
        if exits >= MAX_EXITS {
            break "exit-budget".to_string();
        }
        exits += 1;
        match machine.vcpu.run() {
            Ok(VcpuExit::IoOut(wine_page::PORT, data))
                if matches!(kind, Demo::Wine | Demo::Wow) =>
            {
                transfer.exchange(
                    data,
                    &mut machine.memory,
                    &mut intake,
                    display.as_mut().ok_or("missing Wine display")?,
                )?;
            }
            Ok(VcpuExit::IoIn(intake::SIZE, data)) if is_analysis => intake.start(data)?,
            Ok(VcpuExit::IoIn(intake::DATA, data)) if is_analysis => intake.read(data)?,
            Ok(VcpuExit::IoOut(intake::SIZE, data)) if is_analysis => intake.begin_result(data)?,
            Ok(VcpuExit::IoOut(intake::DATA, data)) if is_analysis => intake.confirm(data)?,
            Ok(VcpuExit::IoOut(display::VIDEO, data)) if let Some(device) = display.as_mut() => {
                device.append(data)?;
            }
            Ok(VcpuExit::IoIn(display::INPUT, data)) if let Some(device) = display.as_mut() => {
                device.exchange(data)?;
            }
            Ok(VcpuExit::IoOut(port, data)) => {
                if data.is_empty() || data.len() > 4096 {
                    break "invalid-PIO-length".into();
                }
                if port == 0xf4 && kind == Demo::PauseResume && data == [1] {
                    transition(&mut lifecycle, &mut trace, State::Paused)?;
                    // KVM_RUN is no longer active; resume on the next call.
                    transition(&mut lifecycle, &mut trace, State::Running)?;
                } else {
                    for &byte in data {
                        let output = match port {
                            0xe9 => Some(byte),
                            0x3f8..=0x3ff => serial.write((port - 0x3f8) as usize, byte),
                            _ => None, // unmapped PIO writes have no host effect
                        };
                        if let Some(byte) = output {
                            if console.len() == MAX_CONSOLE {
                                console_overflow = true;
                            } else {
                                console.push(byte);
                            }
                        }
                    }
                }
            }
            Ok(VcpuExit::IoIn(port, data)) => {
                if data.is_empty() || data.len() > 4096 {
                    break "invalid-PIO-length".into();
                }
                for byte in data {
                    *byte = if (0x3f8..=0x3ff).contains(&port) {
                        serial.read((port - 0x3f8) as usize)
                    } else {
                        0xff
                    };
                }
            }
            Ok(VcpuExit::Hlt) => break "halt".into(),
            Ok(VcpuExit::MmioRead(address, data))
                if is_analysis && block::Block::handles(address) =>
            {
                disk.read(address, data)?;
            }
            Ok(VcpuExit::MmioWrite(address, data))
                if is_analysis && block::Block::handles(address) =>
            {
                disk.write(address, data, &mut machine.memory)?;
                if disk.irq != disk_irq {
                    checked(machine.vm.set_irq_line(block::IRQ, disk.irq), "block IRQ")?;
                    disk_irq = disk.irq;
                }
            }
            Ok(VcpuExit::MmioRead(address, data))
                if net.is_some() && net::Net::handles(address) =>
            {
                net.as_ref().unwrap().read(address, data)?;
            }
            Ok(VcpuExit::MmioWrite(address, data))
                if net.is_some() && net::Net::handles(address) =>
            {
                let device = net.as_mut().unwrap();
                device.write(address, data, &mut machine.memory)?;
                if device.irq != net_irq {
                    checked(machine.vm.set_irq_line(net::IRQ, device.irq), "net IRQ")?;
                    net_irq = device.irq;
                }
            }
            // This chipset window is explicitly unpopulated. Probe reads get
            // all-ones bus data; it is never mapped to physical host hardware.
            Ok(VcpuExit::MmioRead(address, data)) if absent_chipset_access(address, data.len()) => {
                data.fill(0xff)
            }
            Ok(VcpuExit::MmioWrite(address, data))
                if absent_chipset_access(address, data.len()) => {}
            Ok(VcpuExit::Shutdown) => break "shutdown".into(),
            Ok(VcpuExit::SystemEvent(event, _)) => break format!("system-event-{event}"),
            Ok(other) => break format!("unsupported-exit: {other:?}"),
            Err(error) if error.errno() == libc::EINTR => continue,
            Err(error) => break format!("KVM_RUN-error: {error}"),
        }
        if linux && serial.irq_pending() != serial_irq {
            let pending = serial.irq_pending();
            if let Err(error) = machine.vm.set_irq_line(4, pending) {
                break format!("UART IRQ error: {error}");
            }
            serial_irq = pending;
        }
        if console_overflow {
            break "console-budget".into();
        }
    };
    let elapsed = start.elapsed();
    drop(alarm);
    transition(&mut lifecycle, &mut trace, State::Stopping)?;
    transition(&mut lifecycle, &mut trace, State::Discarding)?;
    machine.cleanup()?;
    transition(&mut lifecycle, &mut trace, State::Discarded)?;
    let console = String::from_utf8_lossy(&console).into_owned();
    let success = match kind {
        Demo::Hello | Demo::PauseResume => reason == "halt" && console == HELLO,
        Demo::Analysis | Demo::MockNet | Demo::Download | Demo::Gui | Demo::Wine | Demo::Wow => {
            reason == "shutdown" && intake.complete()
        }
        Demo::Linux => {
            reason == "shutdown"
                && console.contains("VM_STAGE2_LINUX_BOOT_OK")
                && console.contains("VM_STAGE2_BUSYBOX_OK")
        }
        Demo::Timeout
        | Demo::SetupFailure
        | Demo::UnsupportedMmio
        | Demo::ConsoleBudget
        | Demo::GuardHang
        | Demo::GuardMemoryPressure => false,
    };
    Ok(DemoReport {
        success,
        stop_reason: reason,
        console,
        exits,
        elapsed,
        transitions: trace,
    })
}

fn absent_chipset_access(address: u64, length: usize) -> bool {
    (1..=8).contains(&length)
        && address >= 0xfed8_0000
        && address
            .checked_add(length as u64)
            .is_some_and(|end| end <= 0xfed8_1000)
}

const VIRTUAL_CPU_BRAND: &[u8; 48] =
    b"my_vm Virtual CPU\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

fn brand_words(leaf: u32) -> (u32, u32, u32, u32) {
    let base = ((leaf - 0x8000_0002) as usize) * 16;
    let word = |off| {
        u32::from_le_bytes(
            VIRTUAL_CPU_BRAND[base + off..base + off + 4]
                .try_into()
                .unwrap(),
        )
    };
    (word(0), word(4), word(8), word(12))
}

/// Strip host CPU model string, physical core topology, serial/PMU/thermal/nested
/// features so the guest sees only a single generic virtual CPU.
fn sanitize_cpuid_slice(entries: &mut [kvm_cpuid_entry2]) {
    for entry in entries.iter_mut() {
        match entry.function {
            0x0000_0000 => {
                entry.eax = entry.eax.min(0x0000_000d);
            }
            0x0000_0001 => {
                // Single logical CPU, initial APIC ID 0, brand index 0; keep CLFLUSH line size.
                entry.ebx = (entry.ebx & 0x0000_ff00) | (1 << 16);
                // Strip DTES64, MONITOR, DS-CPL, VMX, SMX, EIST, TM2, CNXT-ID, SDBG,
                // xTPR, PDCM, DCA, x2APIC, TSC-Deadline; advertise Hypervisor Present.
                const CLEAR_ECX: u32 = (1 << 2)
                    | (1 << 3)
                    | (1 << 4)
                    | (1 << 5)
                    | (1 << 6)
                    | (1 << 7)
                    | (1 << 8)
                    | (1 << 10)
                    | (1 << 11)
                    | (1 << 14)
                    | (1 << 15)
                    | (1 << 18)
                    | (1 << 21)
                    | (1 << 24);
                entry.ecx &= !CLEAR_ECX;
                entry.ecx |= 1 << 31;
                // Strip PSN, DS, ACPI, SS, HTT, TM, PBE.
                const CLEAR_EDX: u32 = (1 << 18)
                    | (1 << 21)
                    | (1 << 22)
                    | (1 << 27)
                    | (1 << 28)
                    | (1 << 29)
                    | (1 << 31);
                entry.edx &= !CLEAR_EDX;
            }
            0x0000_0007 if entry.index == 0 => {
                entry.eax = 0;
                // Strip SGX, HLE, RTM, RDT-M, MPX, RDT-A, Intel PT, AVX-512, PKU.
                entry.ebx &= !((1 << 2)
                    | (1 << 4)
                    | (1 << 11)
                    | (1 << 12)
                    | (1 << 14)
                    | (1 << 15)
                    | (1 << 16)
                    | (1 << 17)
                    | (1 << 25)
                    | (1 << 26)
                    | (1 << 27)
                    | (1 << 28)
                    | (1 << 30)
                    | (1 << 31));
                // Strip PKU, OSPKE, WAITPKG, SGX_LC, PKS.
                entry.ecx &= !((1 << 3) | (1 << 4) | (1 << 5) | (1 << 30) | (1 << 31));
                // Strip Hybrid, PCONFIG, ARCH_LBR, AMX.
                entry.edx &=
                    !((1 << 15) | (1 << 18) | (1 << 19) | (1 << 22) | (1 << 24) | (1 << 25));
            }
            0x0000_000d if entry.index == 0 => {
                // Advertise only baseline x87/SSE/AVX XSAVE components with exact architectural sizes.
                entry.eax &= 0x7;
                entry.edx = 0;
                let size = if (entry.eax & 0x4) != 0 { 832 } else { 576 };
                entry.ebx = size;
                entry.ecx = size;
            }
            0x0000_000d if entry.index == 1 => {
                entry.eax &= 0x1; // XSAVEOPT only.
                entry.ebx = 576;
                entry.ecx = 0;
                entry.edx = 0;
            }
            0x0000_000d if entry.index == 2 => {
                // AVX YMM_Hi128 component geometry (256 bytes at offset 576).
                entry.eax = 256;
                entry.ebx = 576;
                entry.ecx = 0;
                entry.edx = 0;
            }
            0x4000_0000..=0x4000_0001 => {
                // Allow KVM paravirt signature/features leaf.
            }
            0x8000_0000 => {
                entry.eax = entry.eax.min(0x8000_0008);
            }
            0x8000_0001 => {
                // Hide AMD PkgType/BrandId in EBX.
                entry.ebx = 0;
                // Strip SVM, ExtApicSpace, AltMovCr8, IBS, SKINIT, WDT, LWP, NodeId,
                // TBM, TopologyExt, PerfCtrExtCore/NB/L2I, DataBkptExt, PerfTsc, MWAITX.
                const CLEAR_EXT_ECX: u32 = (1 << 2)
                    | (1 << 3)
                    | (1 << 4)
                    | (1 << 10)
                    | (1 << 12)
                    | (1 << 13)
                    | (1 << 15)
                    | (1 << 19)
                    | (1 << 21)
                    | (1 << 22)
                    | (1 << 23)
                    | (1 << 24)
                    | (1 << 26)
                    | (1 << 27)
                    | (1 << 28)
                    | (1 << 29);
                entry.ecx &= !CLEAR_EXT_ECX;
            }
            0x8000_0002..=0x8000_0004 => {
                let (a, b, c, d) = brand_words(entry.function);
                entry.eax = a;
                entry.ebx = b;
                entry.ecx = c;
                entry.edx = d;
            }
            0x8000_0007 => {
                entry.eax = 0;
                entry.ebx = 0;
                entry.ecx = 0;
                entry.edx &= 1 << 8; // Keep Invariant TSC only.
            }
            0x8000_0008 => {
                // Keep physical/virtual address width in EAX; hide core count and host topology.
                entry.ebx = 0;
                entry.ecx = 0;
                entry.edx = 0;
            }
            // Strict allowlist: zero all other leaves/subleaves (including 0x3, 0x7 index>0, 0xd index>2).
            _ => {
                entry.eax = 0;
                entry.ebx = 0;
                entry.ecx = 0;
                entry.edx = 0;
            }
        }
    }
}

fn sanitize_cpuid(cpuid: &mut CpuId) -> Result<()> {
    let mut present = [false; 3];
    for entry in cpuid.as_slice() {
        if (0x8000_0002..=0x8000_0004).contains(&entry.function) {
            present[(entry.function - 0x8000_0002) as usize] = true;
        }
    }
    for (i, exists) in present.into_iter().enumerate() {
        if !exists {
            let leaf = 0x8000_0002 + i as u32;
            let (eax, ebx, ecx, edx) = brand_words(leaf);
            checked(
                cpuid.push(kvm_cpuid_entry2 {
                    function: leaf,
                    eax,
                    ebx,
                    ecx,
                    edx,
                    ..Default::default()
                }),
                "push virtual CPU brand leaf",
            )?;
        }
    }
    sanitize_cpuid_slice(cpuid.as_mut_slice());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn worker_requires_separate_setup_and_run_grants() {
        assert!(require_grant(&mut &b"G"[..], b'G').is_ok());
        assert!(require_grant(&mut &b"A"[..], b'A').is_ok());
        for bad in [b"".as_slice(), b"G", b"GA", b"AA", b"?", b"R"] {
            assert!(require_grant(&mut &bad[..], b'A').is_err());
        }
        assert!(require_grant(&mut &b"GA"[..], b'G').is_err());
        assert!(require_grant(&mut &b"A"[..], b'G').is_err());
    }
    #[test]
    fn ram_writes_reject_overflow_and_edges() {
        assert!(GuestRam::new(0).is_err());
        assert!(GuestRam::new(4097).is_err());
        let mut ram = GuestRam::new(4096).unwrap();
        assert!(ram.write(4095, &[1]).is_ok());
        assert!(ram.write(4095, &[1, 2]).is_err());
        assert!(ram.write(u64::MAX, &[1]).is_err());
        assert!(ram.write(0, &[]).is_err());
        ram.release().unwrap();
        assert!(ram.write(0, &[1]).is_err());
    }
    #[test]
    fn bzimage_layout_rejects_truncation_and_overlap() {
        assert!(linux_layout(&[], 1, MAX_RAM_SIZE).is_err());
        let mut kernel = vec![0; 8192];
        kernel[0x202..0x206].copy_from_slice(b"HdrS");
        kernel[0x1fe..0x200].copy_from_slice(&0xaa55u16.to_le_bytes());
        kernel[0x206..0x208].copy_from_slice(&0x20cu16.to_le_bytes());
        kernel[0x211] = 1;
        kernel[0x234] = 1;
        put32(&mut kernel, 0x260, 8192);
        put32(&mut kernel, 0x1f4, 256);
        put32(&mut kernel, 0x230, 0x200000);
        put32(&mut kernel, 0x22c, 0x7fff_ffff);
        put32(&mut kernel, 0x238, 2048);
        assert!(linux_layout(&kernel, 4096, MAX_RAM_SIZE).is_ok());
        put32(&mut kernel, 0x260, u32::MAX);
        assert!(linux_layout(&kernel, 4096, MAX_RAM_SIZE).is_err());
        assert!(linux_layout(&kernel, 0, MAX_RAM_SIZE).is_err());
    }
    #[test]
    fn serial_divisor_loopback_and_console_are_separate() {
        let mut serial = Serial::default();
        serial.write(3, 0x80);
        assert_eq!(serial.write(0, 1), None);
        assert_eq!(serial.read(0), 1);
        serial.write(1, 0xff);
        assert_eq!(serial.read(1), 0xff);
        serial.write(3, 3);
        assert_eq!(serial.read(1), 0);
        serial.write(1, 0xff);
        assert_eq!(serial.read(1), 0x0f);
        assert_eq!(serial.write(0, b'A'), Some(b'A'));
        serial.write(4, 0x10);
        assert_eq!(serial.write(0, b'B'), None);
        assert_eq!(serial.read(5) & 1, 1);
        assert_eq!(serial.read(0), b'B');
        assert_eq!(serial.read(5) & 1, 0);
    }

    #[test]
    fn only_explicit_absent_mmio_window_is_accepted() {
        assert!(absent_chipset_access(0xfed8_03c0, 4));
        assert!(absent_chipset_access(0xfed8_0fff, 1));
        assert!(!absent_chipset_access(0xfed8_0fff, 2));
        assert!(!absent_chipset_access(0xfed8_0000, 0));
        assert!(!absent_chipset_access(u64::MAX, 8));
        assert!(!absent_chipset_access(0x40000000, 4));
    }

    #[test]
    fn serial_tx_interrupt_is_gated_acknowledged_and_reasserted() {
        let mut serial = Serial::default();
        serial.write(1, 2);
        assert!(!serial.irq_pending()); // PC OUT2 gate is closed
        serial.write(4, 8);
        assert!(serial.irq_pending());
        assert_eq!(serial.read(2), 2);
        assert!(!serial.irq_pending());
        assert_eq!(serial.write(0, b'X'), Some(b'X'));
        assert!(serial.irq_pending());
        serial.write(1, 0);
        assert!(!serial.irq_pending());
        serial.write(1, 2);
        assert!(serial.irq_pending());
    }

    #[test]
    fn cpuid_sanitization_hides_host_brand_topology_and_nested_features() {
        let mut entries = vec![
            kvm_cpuid_entry2 {
                function: 0,
                eax: 0x20,
                ..Default::default()
            },
            kvm_cpuid_entry2 {
                function: 1,
                ebx: 0x0510_0822,
                ecx: (1 << 5) | (1 << 3) | (1 << 21) | (1 << 30),
                edx: (1 << 18) | (1 << 28) | (1 << 29) | 1,
                ..Default::default()
            },
            kvm_cpuid_entry2 {
                function: 0x0a,
                eax: 0x0730_0404,
                ebx: 0xff,
                ..Default::default()
            },
            kvm_cpuid_entry2 {
                function: 0x8000_0000,
                eax: 0x8000_001e,
                ..Default::default()
            },
            kvm_cpuid_entry2 {
                function: 0x8000_0001,
                ecx: (1 << 2) | (1 << 22) | (1 << 29) | 1,
                ..Default::default()
            },
            kvm_cpuid_entry2 {
                function: 0x8000_0002,
                eax: 0x444d_4120,
                ebx: 0x657a_7952,
                ecx: 0x6e20_206e,
                edx: 0x3720_4941,
                ..Default::default()
            },
            kvm_cpuid_entry2 {
                function: 0x8000_0003,
                eax: 0x1111_1111,
                ..Default::default()
            },
            kvm_cpuid_entry2 {
                function: 0x8000_0004,
                eax: 0x2222_2222,
                ..Default::default()
            },
            kvm_cpuid_entry2 {
                function: 0x8000_0008,
                eax: 0x0000_3030,
                ecx: 0x0000_000f,
                ..Default::default()
            },
            kvm_cpuid_entry2 {
                function: 0x8000_001e,
                eax: 0x1234,
                ebx: 0x5678,
                ..Default::default()
            },
        ];
        sanitize_cpuid_slice(&mut entries);
        assert_eq!(entries[0].eax, 0x0d);
        assert_eq!(entries[1].ebx, 0x0001_0800);
        assert_eq!(entries[1].ecx & ((1 << 5) | (1 << 3) | (1 << 21)), 0);
        assert_ne!(entries[1].ecx & (1 << 30), 0); // RDRAND preserved
        assert_ne!(entries[1].ecx & (1 << 31), 0); // Hypervisor present set
        assert_eq!(entries[1].edx & ((1 << 18) | (1 << 28) | (1 << 29)), 0);
        assert_eq!(entries[2].eax, 0);
        assert_eq!(entries[3].eax, 0x8000_0008);
        assert_eq!(entries[4].ecx & ((1 << 2) | (1 << 22) | (1 << 29)), 0);
        let mut brand = Vec::new();
        for e in &entries[5..8] {
            for w in [e.eax, e.ebx, e.ecx, e.edx] {
                brand.extend_from_slice(&w.to_le_bytes());
            }
        }
        assert_eq!(&brand[..], VIRTUAL_CPU_BRAND);
        assert_eq!(entries[8].eax, 0x0000_3030);
        assert_eq!(entries[8].ecx, 0);
        assert_eq!(entries[9].eax, 0);
        assert_eq!(entries[9].ebx, 0);
    }

    #[test]
    fn fixture_loader_rejects_tampering_and_oversize() {
        let name = format!(
            "vm-fixture-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(name);
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        std::fs::write(&path, b"abc").unwrap();
        assert_eq!(read_verified(&path, digest, 3).unwrap(), b"abc");
        assert!(read_verified(&path, digest, 2).is_err());
        let mut ram = GuestRam::new(4096).unwrap();
        let mut copy = [0; 4];
        ram.write(4092, b"!xyz").unwrap();
        Fixture::open(&path, 3)
            .unwrap()
            .verify_into(ram.writable(4093, 3).unwrap(), digest)
            .unwrap();
        ram.read_exact(4092, &mut copy).unwrap();
        assert_eq!(&copy, b"!abc");

        let grown = Fixture::open(&path, 3).unwrap();
        std::fs::write(&path, b"abcd").unwrap();
        assert!(grown.verify_into(&mut copy[..3], digest).is_err());
        let truncated = Fixture::open(&path, 4).unwrap();
        std::fs::write(&path, b"abc").unwrap();
        assert!(truncated.verify_into(&mut copy, digest).is_err());
        assert!(
            Fixture::open(&path, 3)
                .unwrap()
                .verify_into(&mut copy, digest)
                .is_err()
        );
        std::fs::write(&path, b"abd").unwrap();
        assert!(read_verified(&path, digest, 3).is_err());
        std::fs::remove_file(path).unwrap();
    }
}
