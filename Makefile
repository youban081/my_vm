# my_vm — Unified developer & user task runner (offline, single-VM-at-a-time)
SHELL := /bin/bash
PYTHON := /usr/bin/python3
UV := .tools/bin/uv
VMCTL := target/release/vmctl

# Even with make -j, the live suites share a single session directory.
.NOTPARALLEL:

.PHONY: test-guest-tls test-download-vpn test-download test-perf help run build check check-images fuzz-long recover sbom notices test-gtk test-kvm test-linux test-all clean-check

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  \033[1;32m%-14s\033[0m %s\n", $$1, $$2}' $(MAKEFILE_LIST)

run: ## Launch the GTK4 Secure Vault & Disposable Analysis app (MY_VM_LANG=ko|en|ja)
	$(PYTHON) tools/analysis_gui.py

build: ## Build release vmctl offline (-j1)
	cargo build --offline --locked --release -j1 -p vmctl

check: ## Run full offline validation (Python, Rust 140k fuzz, Clippy, CLI, C23/C++23, -fanalyzer)
	$(UV) run --offline --locked --cache-dir .cache/uv python tools/check.py --native

check-images: ## Verify Wine & WoW64 guest kernels, locales, and SquashFS digests
	$(PYTHON) tools/check_wine_image.py

FUZZ_SECS ?= 60
fuzz-long: ## Run time-bounded CSPRNG-seeded release fuzzing across all 10 parsers (e.g. FUZZ_SECS=86400 make fuzz-long)
	MY_VM_FUZZ_SECS=$(FUZZ_SECS) cargo test --offline --locked --release --workspace -- --ignored --test-threads=1 --nocapture

recover: ## Safely retire any unrecovered orphan VM sessions
	$(VMCTL) secure-recover

sbom: ## Regenerate CycloneDX 1.5 SBOM and supply-chain audit
	$(PYTHON) tools/generate_sbom.py

notices: ## Rebuild and verify offline third-party notices and source archive
	$(PYTHON) tools/build_notices.py
	$(PYTHON) tools/check_notices.py --sources

test-gtk test-linux: export MY_VM_LANG := ko
test-gtk: ## Run live GTK4 suites sequentially (i18n, UX/security, licenses, Wine, WoW64)
	$(PYTHON) tools/check_i18n_gtk.py
	$(PYTHON) tools/check_ux_security.py
	$(PYTHON) tools/check_licenses_gtk.py
	$(PYTHON) tools/check_wine_gtk.py
	$(PYTHON) tools/check_wow_gtk.py

.tools/bin/download-guard.so: tools/download_guard.c
	mkdir -p .tools/bin
	/usr/bin/gcc -std=c23 -Os -Wall -Wextra -Werror -fPIC -shared -Wl,-z,relro,-z,now -s -o $@ $<

test-download-vpn: ## Opt-in live VPN check over the real internet: MY_VM_LIVE_VPN=1 make test-download-vpn
	@test "$${MY_VM_LIVE_VPN:-}" = 1 || { echo "Refusing: this test uses a real VPN tunnel and the internet. Re-run with MY_VM_LIVE_VPN=1." >&2; exit 2; }
	$(PYTHON) -B tools/prepare_guest_tls.py
	$(PYTHON) -B tools/prepare_download_image.py
	$(MAKE) build clean-check .tools/bin/download-guard.so
	$(PYTHON) -I tools/download_gateway.py --report docs/evidence/download-vpn.json
	$(MAKE) clean-check
	$(PYTHON) -I -B tools/check_download_url_live.py
	$(MAKE) clean-check

test-guest-tls: ## Pin and verify Mbed TLS + CA packages, then run the local in-guest TLS client checks (loopback only)
	$(PYTHON) -B tools/prepare_guest_tls.py
	$(PYTHON) -I -B tools/check_guest_tls.py
	-$(PYTHON) -I -B tools/check_guest_tls_updates.py  # report-only: exit 3 = newer Ubuntu package to re-pin

test-perf: build clean-check ## Run PERF-01 repeatable memory and latency regression baseline (1 VM at a time)
	$(PYTHON) tools/check_perf_baseline.py
	$(MAKE) clean-check

test-download: build ## Exercise the pinned mock download, GTK review UI, and offline handoff, one VM at a time
	$(PYTHON) tools/check_download_vm.py
	$(PYTHON) -B tools/check_download_stream.py
	$(PYTHON) tools/check_download_gui.py

test-kvm: ## Run live KVM suites sequentially (1 VM at a time)
	$(PYTHON) tools/check_hardening.py
	$(PYTHON) tools/check_worker_policy.py
	$(PYTHON) tools/check_crash_recovery.py
	$(PYTHON) tools/check_isolation.py
	$(PYTHON) tools/check_mock_net.py
	$(PYTHON) tools/check_egress.py
	$(PYTHON) tools/check_wine.py
	$(PYTHON) tools/check_wine_compat.py
	$(PYTHON) tools/check_wow.py
	$(PYTHON) tools/check_vault_memory.py

test-linux: ## Exercise Linux X11, saved apps, and disposable analysis in GTK4
	$(PYTHON) tools/check_linux_gui.py
	$(PYTHON) tools/check_linux_gui_gtk.py
	$(PYTHON) tools/check_apps_gui.py
	$(PYTHON) tools/check_modes_gui.py
	$(PYTHON) tools/check_analysis_gui.py

test-all: build check check-images test-kvm test-gtk test-linux clean-check ## Run full build, offline, KVM, and GTK verification

clean-check: ## Verify zero leftover sessions or systemd vm-* scopes
	@dir=.state/stage3/sessions; test -d "$$dir" && test ! -L "$$dir" || { echo "Cannot verify session directory" >&2; exit 1; }; \
		found=$$(find "$$dir" -mindepth 1 -maxdepth 1 -printf x -quit) || exit 1; \
		test -z "$$found" || { echo "Leftover sessions found!" >&2; exit 1; }
	@units=$$(systemctl --user list-units 'vm-*' --no-pager --no-legend --all) || exit 1; \
		test -z "$$units" || { echo "Leftover vm-* scopes found!" >&2; exit 1; }
	@echo "Host state clean: 0 sessions, 0 vm-* scopes."
