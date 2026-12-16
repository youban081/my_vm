# 소스에서 빌드하기

이 저장소는 Linux x86-64 개발용입니다. 소스 검사만 하려면 첫 번째 절까지만 진행하세요. 실제 앱을 실행하려면 게스트 이미지도 만들어야 합니다. 모든 명령은 저장소 루트에서 일반 사용자로 실행합니다.

## 소스 검사

[기준 환경](../config/development.toml)은 Ubuntu 26.04, Rust 1.100.1, Python 3.14.4, uv 0.13.15, GCC/G++ 15.2입니다. Rust의 rustfmt와 Clippy, GNU Make, 시스템 Python의 cryptography가 필요합니다. 호스트 GUI는 시스템 Python의 PyGObject와 GTK 4를 사용합니다.

처음에는 공식 배포처에서 고정된 도구 버전과 의존성을 준비합니다. 아래 uv 설치 스크립트는 고정한 SHA-256을 확인합니다. Cargo는 잠금 파일의 의존성을 가져옵니다. 준비가 끝나면 빌드와 검사는 오프라인으로 실행합니다.

```bash
mkdir -p .cache docs/evidence/{apps,gui,hardening,isolation,mock-net,wine,wine-compat,wow,licenses,release}
python3 tools/install_uv.py
cargo fetch --locked
make build check
```

`make check`는 Python 테스트, Rust 포맷·Clippy·테스트, CLI의 실행 거부와 출력 형식, C/C++ 검사를 수행합니다. 이 결과만으로 실제 VM 격리를 확인할 수 없습니다.

## 게스트 이미지 준비

설치 도구는 고정한 Ubuntu 패키지, 로컬 APT 색인과 Ubuntu 키링, 커널 서명 및 해시를 사용합니다. GnuPG, gpgv, dpkg-deb, 커널 빌드 도구, binutils, X11·Xtst, localedef, SquashFS 도구와 xz가 필요합니다. 호스트에서 빌드 입력을 내려받는 단계입니다. 서명·해시가 다르거나 해당 패키지가 없으면 중단하고 [입력 설정](../config/)과 배포처를 확인하세요. 검증을 건너뛰지 마세요.

메모리 사용량을 줄이기 위해 커널을 하나씩 빌드합니다. `--net`은 격리 시험용 모의 네트워크 커널입니다. 게스트에 인터넷을 연결하는 단계는 없습니다.

```bash
python3 tools/prepare_guest.py
python3 tools/prepare_kernel_sources.py
python3 tools/build_minimal_kernel.py --jobs 1
python3 tools/install_minimal_guest.py
python3 tools/build_minimal_kernel.py --disk --jobs 1
python3 tools/build_minimal_kernel.py --net --jobs 1
python3 tools/prepare_analysis.py

python3 tools/prepare_gui_packages.py
python3 tools/build_minimal_kernel.py --gui --jobs 1
python3 tools/prepare_gui.py

python3 tools/prepare_wine_packages.py
python3 tools/wine_runtime.py
python3 tools/build_minimal_kernel.py --wine --jobs 1
python3 tools/prepare_gui.py --wine
python3 tools/wow_runtime.py
python3 tools/build_minimal_kernel.py --wow --jobs 1
python3 tools/prepare_gui.py --wow
make build check-images check
```

이미지를 만들면 매니페스트와 Rust 해시 상수가 갱신됩니다. 변경 사항을 검토하고 다시 빌드하세요. 배포판 패키지와 도구 버전에 따라 결과가 달라질 수 있습니다. 로컬 캐시, 생성 이미지, 개인 금고와 측정 로그는 공개본에서 제외합니다.

## 실행 및 실기기 검사

KVM API 12와 일반 사용자의 `/dev/kvm` 접근 권한, systemd 사용자 세션, cgroup v2, bubblewrap, 그래픽 세션이 필요합니다. 먼저 [보안 제약](../SECURITY.md)을 확인하세요. `make run`으로 앱을 열고 기본 카운터로 동작을 확인할 수 있습니다.

앱을 닫은 다음 `make test-all`로 전체 검사를 순차 실행합니다. 동시에 VM을 두 개 실행하지 마세요. 실기기 검사에는 32비트 코드 생성을 지원하는 GCC와 i386pe·i386pep를 지원하는 GNU ld도 필요합니다. `make clean-check`로 잔여 세션을 확인합니다. 장시간 퍼징과 의도적인 메모리 고갈 시험은 기본 검사에 포함되지 않습니다.
