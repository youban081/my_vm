//! KVM probe and fixed, harmless development fixtures. No sample execution API.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod runtime;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use runtime::{
    ANALYSIS_INITRD, ANALYSIS_KERNEL, ANALYSIS_PROBE, DEFAULT_RAM_MIB, DOWNLOAD_INITRD, Demo,
    DemoReport, GUI_INITRD, GUI_KERNEL, NET_KERNEL, WINE_INITRD, WINE_KERNEL, WOW_INITRD,
    WOW_KERNEL, run_demo, run_demo_with_memory, run_hardened_demo,
};
#[derive(Debug)]
pub enum Probe {
    Available { api_version: i32 },
    Unavailable(std::io::Error),
    UnexpectedApi(i32),
    UnsupportedHost,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn probe() -> Probe {
    let kvm = match kvm_ioctls::Kvm::new() {
        Ok(kvm) => kvm,
        Err(error) => return Probe::Unavailable(std::io::Error::from_raw_os_error(error.errno())),
    };
    let version = kvm.get_api_version();
    match version {
        -1 => Probe::Unavailable(std::io::Error::last_os_error()),
        12 => Probe::Available {
            api_version: version,
        },
        other => Probe::UnexpectedApi(other),
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
pub fn probe() -> Probe {
    Probe::UnsupportedHost
}
