#![forbid(unsafe_code)]
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if args.len() == 2 && args[0] == "__memory-bench-v1" {
        let mib = args[1].to_str().and_then(|s| s.parse::<u32>().ok());
        let Some(mib) = mib.filter(|mib| [16, 24, 32, 48, 64, 96, 128, 256].contains(mib)) else {
            return ExitCode::from(2);
        };
        return match backend_kvm::run_demo_with_memory(backend_kvm::Demo::Linux, mib) {
            Ok(report) => {
                let peak = std::fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|text| {
                        text.lines().find_map(|line| {
                            line.strip_prefix("VmHWM:")
                                .and_then(|s| s.split_whitespace().next())
                                .and_then(|s| s.parse::<u64>().ok())
                        })
                    })
                    .unwrap_or(0);
                println!(
                    "MEMORY_BENCH guest_mib={mib} success={} stop={} elapsed_ms={} bytes={} peak_rss_kib={peak}",
                    report.success,
                    report.stop_reason,
                    report.elapsed.as_millis(),
                    report.console.len()
                );
                if !report.success {
                    println!(
                        "BENCH_DIAGNOSTIC {:?}",
                        report
                            .console
                            .chars()
                            .rev()
                            .take(3000)
                            .collect::<String>()
                            .chars()
                            .rev()
                            .collect::<String>()
                    );
                }
                if report.success {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(error) => {
                eprintln!("MEMORY_BENCH guest_mib={mib} refused={error:?}");
                ExitCode::FAILURE
            }
        };
    }
    if let Some(code) = secure_command(&args) {
        return code;
    }
    if args.len() == 1 && args[0] == "--help" {
        println!(
            "vmctl doctor [--json]  - inspect KVM; analysis execution stays blocked\nvmctl run              - refuse analysis sessions\nvmctl dev-smoke        - fixed harmless machine code\nvmctl dev-pause        - fixed PIO pause/resume handshake\nvmctl dev-timeout      - fixed infinite loop; expected failure after one second\nvmctl dev-linux        - hash-pinned Linux/BusyBox boot\nvmctl dev-selftest     - 10 hardware cases; requires host KVM\nvmctl secure-analyze   - isolated fixed Ubuntu probe and validated events\nvmctl secure-demo      - isolated fixed Linux boot and disposal\nvmctl secure-recover   - retire orphaned fixed-demo sessions\nvmctl secure-selftest  - fault injection suite; excludes intentional OOM"
        );
        return ExitCode::SUCCESS;
    }
    if args.len() == 2 && args[0] == "doctor" && args[1] == "--json" {
        let kvm = match backend_kvm::probe() {
            backend_kvm::Probe::Available { api_version } => {
                format!(r#"{{"status":"available","api_version":{api_version}}}"#)
            }
            backend_kvm::Probe::UnexpectedApi(version) => {
                format!(r#"{{"status":"unexpected_api","api_version":{version}}}"#)
            }
            backend_kvm::Probe::Unavailable(error) => {
                let errno = error
                    .raw_os_error()
                    .map_or("null".into(), |n| n.to_string());
                format!(r#"{{"status":"unavailable","errno":{errno}}}"#)
            }
            backend_kvm::Probe::UnsupportedHost => r#"{"status":"unsupported_host"}"#.into(),
        };
        // Only fixed strings and integers enter this machine-readable output.
        println!(r#"{{"schema_version":1,"kvm":{kvm},"launch_allowed":false}}"#);
        return ExitCode::from(1);
    }
    if args.len() != 1 {
        eprintln!("Usage: vmctl <doctor [--json]|run> (development scaffold; no guest execution)");
        return ExitCode::from(2);
    }
    if let Some(name) = args[0].to_str().filter(|name| name.starts_with("dev-")) {
        return development_demo(name);
    }
    if args[0] == "doctor" {
        let probe = backend_kvm::probe();
        println!("KVM probe: {probe:?}");
        println!(
            "Runtime: BLOCKED (general execution); limited Linux file sessions are experimental"
        );
        for reason in vm_core::launch_blockers() {
            println!("BLOCKED: {reason}");
        }
        // Probe availability alone is never sufficient to approve a launch.
        return ExitCode::from(1);
    }
    if args[0] == "run" {
        eprintln!("Execution refused: runtime security prerequisites are unfinished.");
        for reason in vm_core::launch_blockers() {
            eprintln!("BLOCKED: {reason}");
        }
        return ExitCode::from(1);
    }
    eprintln!("Unknown command. Usage: vmctl <doctor|run>");
    ExitCode::from(2)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn secure_command(args: &[std::ffi::OsString]) -> Option<ExitCode> {
    use std::io::Write;
    let name = args.first()?.to_str()?;
    if !name.starts_with("secure-") && !name.starts_with("__secure-") {
        return None;
    }
    let values: Option<Vec<_>> = args.iter().map(|s| s.to_str()).collect();
    let Some(values) = values else {
        return Some(ExitCode::from(2));
    };
    let result: Result<(), String> = match values.as_slice() {
        ["__secure-download-relay-v1"] => host_security::relay(),
        ["secure-download-check"] => session_manager::check_download_profile().map(|()| {
            println!("Profile syntax accepted. Tunnel not connected. Internet disabled.");
        }),
        ["__secure-broker-v1"]
        | ["__secure-file-broker-v1"]
        | ["__secure-gui-broker-v1"]
        | ["__secure-wine-broker-v1"]
        | ["__secure-wow-broker-v1"] => {
            let mode = match name {
                "__secure-file-broker-v1" => session_manager::BrokerMode::File,
                "__secure-gui-broker-v1" => session_manager::BrokerMode::Gui,
                "__secure-wine-broker-v1" => session_manager::BrokerMode::Wine,
                "__secure-wow-broker-v1" => session_manager::BrokerMode::Wow,
                _ => session_manager::BrokerMode::Fixture,
            };
            return Some(if session_manager::broker_main(mode).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        }
        ["__secure-vault-v1"] => {
            return Some(if session_manager::custody_main().is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        }
        ["__secure-net-v1", mac] => {
            return Some(if session_manager::netsim_main(mac).is_ok() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            });
        }
        ["__secure-egress-v1", _] | ["secure-egress"] => {
            return Some(ExitCode::FAILURE);
        }
        ["secure-demo"]
        | ["secure-analyze"]
        | ["secure-display"]
        | ["secure-file"]
        | ["secure-sim"]
        | ["secure-fetch-sim"]
        | ["secure-fetch-vpn"]
        | ["secure-fetch-url"]
        | ["secure-wine"]
        | ["secure-wow"]
        | ["secure-gui"]
        | ["secure-app"] => {
            if name != "secure-demo" {
                eprintln!(
                    "A4_IMAGE {} {} {}",
                    if name == "secure-wow" {
                        backend_kvm::WOW_KERNEL
                    } else if name == "secure-wine" {
                        backend_kvm::WINE_KERNEL
                    } else if name == "secure-gui" {
                        backend_kvm::GUI_KERNEL
                    } else if matches!(
                        name,
                        "secure-sim" | "secure-fetch-sim" | "secure-fetch-vpn" | "secure-fetch-url"
                    ) {
                        backend_kvm::NET_KERNEL
                    } else {
                        backend_kvm::ANALYSIS_KERNEL
                    },
                    if name == "secure-wow" {
                        backend_kvm::WOW_INITRD
                    } else if name == "secure-wine" {
                        backend_kvm::WINE_INITRD
                    } else if name == "secure-gui" {
                        backend_kvm::GUI_INITRD
                    } else if matches!(name, "secure-fetch-vpn" | "secure-fetch-url") {
                        backend_kvm::DOWNLOAD_INITRD
                    } else {
                        backend_kvm::ANALYSIS_INITRD
                    },
                    backend_kvm::ANALYSIS_PROBE
                );
            }
            session_manager::launch(if name == "secure-gui" {
                "gui"
            } else if name == "secure-app" {
                "app"
            } else if name == "secure-wow" {
                "wow"
            } else if name == "secure-wine" {
                "wine"
            } else if name == "secure-fetch-vpn" {
                "fetch-vpn"
            } else if name == "secure-fetch-url" {
                "fetch-url"
            } else if name == "secure-fetch-sim" {
                "fetch-sim"
            } else if name == "secure-sim" {
                "sim"
            } else if name == "secure-file" {
                "file"
            } else if name == "secure-display" {
                "display"
            } else if name == "secure-analyze" {
                "analysis"
            } else {
                "linux"
            })
            .and_then(|status| {
                if status.success() {
                    Ok(())
                } else {
                    Err(format!("secure controller failed: {status}"))
                }
            })
        }
        ["secure-recover"] => session_manager::launch("recover").and_then(|status| {
            if status.success() {
                Ok(())
            } else {
                Err(format!("recovery refused: {status}"))
            }
        }),
        ["secure-selftest"] => session_manager::selftest(),
        ["__secure-manager-v1", mode, id] if host_security::valid_id(id) => {
            session_manager::manager(mode, id)
        }
        ["__secure-watchdog-v1", mode, id] if host_security::valid_id(id) => {
            session_manager::watchdog(mode, id)
        }
        ["__secure-worker-v1", mode] => {
            let kind = match *mode {
                "linux" => backend_kvm::Demo::Linux,
                "analysis" => backend_kvm::Demo::Analysis,
                "gui" => backend_kvm::Demo::Gui,
                "wine" => backend_kvm::Demo::Wine,
                "wow" => backend_kvm::Demo::Wow,
                "sim" => backend_kvm::Demo::MockNet,
                "download" => backend_kvm::Demo::Download,
                "hello" => backend_kvm::Demo::Hello,
                "hang" => backend_kvm::Demo::GuardHang,
                "memory-limit" => backend_kvm::Demo::GuardMemoryPressure,
                _ => {
                    eprintln!("unknown secure worker fixture");
                    return Some(ExitCode::from(2));
                }
            };
            backend_kvm::run_hardened_demo(kind).and_then(|report| {
                if report.success {
                    if matches!(
                        kind,
                        backend_kvm::Demo::Analysis
                            | backend_kvm::Demo::MockNet
                            | backend_kvm::Demo::Download
                            | backend_kvm::Demo::Gui
                            | backend_kvm::Demo::Wine
                            | backend_kvm::Demo::Wow
                    ) {
                        let mut total = 0;
                        for line in report.console.lines().filter(|s| s.starts_with("A4 ")) {
                            total += line.len() + 1;
                            if total > 1024 {
                                return Err("event budget exceeded".into());
                            }
                            eprintln!("{line}");
                        }
                    }
                    std::io::stdout()
                        .write_all(b"D")
                        .and_then(|_| std::io::stdout().flush())
                        .map_err(|e| e.to_string())
                } else {
                    Err(format!(
                        "fixed guest did not complete: {}",
                        report.stop_reason
                    ))
                }
            })
        }
        _ => {
            eprintln!(
                "Usage: vmctl <secure-demo|secure-analyze|secure-selftest|secure-recover>; no sample arguments"
            );
            return Some(ExitCode::from(2));
        }
    };
    Some(match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Secure path refused: {error:?}");
            ExitCode::FAILURE
        }
    })
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn secure_command(args: &[std::ffi::OsString]) -> Option<ExitCode> {
    if args
        .first()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.starts_with("secure-") || s.starts_with("__secure-"))
    {
        eprintln!("Secure profile requires Linux x86-64");
        Some(ExitCode::FAILURE)
    } else {
        None
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn development_demo(name: &str) -> ExitCode {
    use backend_kvm::{Demo, run_demo};
    fn display(report: &backend_kvm::DemoReport) {
        // Terminal escape sequences from the guest are rendered as text.
        for character in report.console.chars() {
            if character == '\n' || character == '\t' || (' '..='~').contains(&character) {
                print!("{character}");
            } else if character != '\r' {
                print!("\\u{{{:x}}}", character as u32);
            }
        }
        println!(
            "\nDevelopment result: success={}, stop={}, exits={}, elapsed_ms={}",
            report.success,
            report.stop_reason,
            report.exits,
            report.elapsed.as_millis()
        );
        println!("Lifecycle: {:?}", report.transitions);
    }
    fn fd_count() -> std::io::Result<usize> {
        Ok(std::fs::read_dir("/proc/self/fd")?.count())
    }
    if name == "dev-selftest" {
        let before = match fd_count() {
            Ok(count) => count,
            Err(error) => {
                eprintln!("FD baseline: {error}");
                return ExitCode::FAILURE;
            }
        };
        let cases = [
            Demo::Hello,
            Demo::Hello,
            Demo::Hello,
            Demo::PauseResume,
            Demo::Timeout,
            Demo::SetupFailure,
            Demo::UnsupportedMmio,
            Demo::ConsoleBudget,
            Demo::Linux,
            Demo::Linux,
        ];
        for kind in cases {
            println!("Testing: {kind:?}");
            let passed = match run_demo(kind) {
                Ok(report) => {
                    if kind == Demo::ConsoleBudget {
                        println!(
                            "Console quota: {} bytes captured; stop={}",
                            report.console.len(),
                            report.stop_reason
                        );
                    } else {
                        display(&report);
                    }
                    if kind == Demo::Timeout {
                        !report.success && report.stop_reason == "deadline"
                    } else if kind == Demo::UnsupportedMmio {
                        !report.success
                            && report.stop_reason.starts_with("unsupported-exit: MmioRead")
                    } else if kind == Demo::ConsoleBudget {
                        !report.success
                            && report.stop_reason == "console-budget"
                            && report.console.len() == 65536
                    } else {
                        report.success
                            && (kind != Demo::PauseResume
                                || report.transitions.contains(&vm_core::State::Paused))
                    }
                }
                Err(error) => {
                    println!("Development error: {error}");
                    kind == Demo::SetupFailure && error.contains("injected setup failure")
                }
            };
            if !passed || fd_count().ok() != Some(before) {
                eprintln!("Hardware selftest failed: {kind:?}; baseline FD count={before}");
                return ExitCode::FAILURE;
            }
            println!("PASS: {kind:?}; FD count returned to {before}");
        }
        println!("PASS: 10 hardware cases; same-process FD count stable after each case");
        return ExitCode::SUCCESS;
    }
    let kind = match name {
        "dev-smoke" => Demo::Hello,
        "dev-pause" => Demo::PauseResume,
        "dev-timeout" => Demo::Timeout,
        "dev-linux" => Demo::Linux,
        _ => {
            eprintln!("Unknown development command");
            return ExitCode::from(2);
        }
    };
    println!("Development fixture: {kind:?}; no analysis files, network or disk devices");
    match run_demo(kind) {
        Ok(report) => {
            display(&report);
            if report.success {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            eprintln!("Development error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn development_demo(_: &str) -> ExitCode {
    eprintln!("Development fixtures require Linux x86-64/KVM");
    ExitCode::FAILURE
}
