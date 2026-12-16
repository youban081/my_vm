# my_vm · Linux 보안폴더와 일회성 분석

**기본 화면은 보안폴더입니다.** 파일과 메모, 설치한 Linux CLI/X11 및 Windows x64·32비트 WoW64 앱과 앱별 데이터를 격리된 Rust 키 금고(`__secure-vault-v1`, `Seccomp=2`, `mlock`)로 암호화해 보관하고, 일회성 분석에서는 선택한 파일의 복사본만 Ubuntu/KVM에서 실행합니다. 개인 폴더와 세션별 쓰기 디스크는 분리합니다. 현재는 소형·중형 프로그램용 실험 단계이며 실제 악성코드 시험을 위한 안전성이 입증되지 않았습니다.

공개 저장소에는 소스와 빌드 설정, 검증에 필요한 해시가 들어 있습니다. **처음 설치할 때는 [빌드 가이드](docs/BUILD.md)를 따라 게스트 이미지를 먼저 만드세요.** 사용 전에 [보안 경계와 한계](SECURITY.md)를 확인하세요.

준비된 프로젝트에서 아래 명령(또는 `make run`, 전체 명령은 `make help`)으로 엽니다.

```bash
make run
# 또는 직접 실행:
/usr/bin/python3 tools/analysis_gui.py
```

**보안폴더 → 앱 → 카운터 설치 → 실행**으로 시작하세요. 잠그고 다시 열어 실행하면 카운터가 이어집니다. **앱 설치**로 단일 Linux x86-64 ELF·sh 또는 Windows EXE를 설치하거나 보관한 파일에서 앱을 설치할 수 있습니다.
- **Linux CLI**: 코드 64 KiB·홈 32 KiB(게스트 18 MiB). **Linux X11 GUI**: 실행 파일 1 MiB·홈 128 KiB(게스트 64 MiB).
- **Windows 소형 x64(Wine)**: EXE 2 MiB·동반 파일 3 MiB·저장 5 MiB(게스트 168 MiB).
- **Windows 32비트 WoW64 / 대용량**: EXE 32 MiB·동반 파일 48 MiB·저장 64 MiB(게스트 384 MiB). **폴더 가져오기**로 하위 폴더가 있는 포터블 앱을 통째로 암호화해 가져오거나, **EXE와 파일 추가**·**960×640**·좌/우클릭·휠 스크롤을 사용할 수 있습니다.
- **다국어 지원 (한국어 · English · 日本語)**: 상단 언어 드롭다운으로 실행 중 즉시 언어를 전환할 수 있으며(`.state/ui-lang` 저장), 환경변수 `MY_VM_LANG=ko|en|ja` 또는 시스템 로캘(`LC_ALL`/`LANG`) 자동 감지를 지원합니다.
- **보안 편의 기능**: 상단 실시간 보안 상태 바(`KVM`, `인터넷 차단`, `게스트 Seccomp`, `Rust 키 금고`, `UI Dumpable=0`), 고아 세션 원클릭 안전 회수, **보안 설정**(실시간 Rust 금고 증명·비밀번호 변경/마스터 키 회전·자동 잠금 시간 설정), 파일·앱 검색(`Ctrl+F`), 즉시 잠금(`Ctrl+L`), 로그인 실패 백오프. 두 모드 모두 실제 인터넷 연결은 차단합니다.

첫 실행에 비밀번호를 직접 설정합니다. 복구 수단은 없습니다. 보안폴더에서는 파일 가져오기·내보내기, 메모 작성과 잠금을 지원합니다. **일회성 분석 → 파일 선택 → 격리 실행**에서 최대 64 KiB의 Linux x86-64 ELF와 첫 줄이 `#!/bin/sh`인 스크립트를 실행할 수 있습니다. 실제 의심 파일에는 분리된 전용 분석 장비가 필요합니다. X11 GUI 앱은 게스트 이미지에 포함된 라이브러리만 사용할 수 있습니다.

분석 VM에는 18 MiB, 기존 부팅 데모에는 16 MiB를 배정합니다. **자체 검사**와 **게스트 화면**은 고정 시험 프로그램만 사용합니다. CLI 진단은 `python3 tools/analysis.py --json`으로 실행합니다.

현재 구현 범위는 다음과 같습니다.

KVM 기능 탐지, 단일 vCPU/16MiB 기본 게스트 RAM, 메모리 범위 검사, 최소 직렬 콘솔, Linux 직접 부팅, 고정 합성 코드의 일시 정지·재개, 실행 시간/출력/exit 한도, VM·메모리 회수, Python 개발 자동화. KVM API 바인딩에는 rust-vmm 라이브러리를 사용합니다.

```bash
cargo run --offline --locked -p vmctl -- doctor
cargo run --offline --locked -p vmctl -- doctor --json
python3 tools/doctor.py
python3 tools/check.py
.tools/bin/uv run --offline --locked --cache-dir .cache/uv python tools/check.py
.tools/bin/uv run --offline --locked --cache-dir .cache/uv python tools/check.py --native
```

호스트 KVM에 접근할 수 있는 일반 사용자 터미널에서 개발 데모를 실행합니다. 작업 샌드박스에 `/dev/kvm`이 없으면 데모는 실패합니다. root로 실행하지 않습니다.

```bash
cargo run --offline --locked -p vmctl -- dev-smoke
cargo run --offline --locked -p vmctl -- dev-pause
cargo run --offline --locked -p vmctl -- dev-linux
cargo run --offline --locked -p vmctl -- dev-selftest
```

Ubuntu 호환 이미지를 준비하려면 먼저 `python3 tools/prepare_guest.py`를 실행한 뒤 빌드합니다. 이 도구는 고정한 Ubuntu 패키지의 공식 서명·SHA-256을 검증하고, 패키지를 설치하지 않고 테스트 이미지와 컴파일할 해시 상수를 생성합니다. 현재 준비 도구는 Ubuntu의 지정된 로컬 APT 목록·키링과 `gpgv`, `dpkg-deb`를 사용합니다. 다른 환경에서 검증을 생략하지 않고 오류로 종료합니다. 출처·버전·원본 해시는 `config/guest-sources.toml`에 있습니다.

`dev-linux`는 두 완료 표식과 KVM 종료를 확인한 경우만 성공합니다. `dev-selftest`는 고정 입력 10개 사례와 같은 프로세스의 FD 개수 복귀를 검사합니다. `dev-timeout`은 무한 루프를 1초 후 중단하는 음성 시험으로 종료 코드 1이 정상입니다. 임의 커널·initrd·샘플·명령행 인자를 받는 옵션은 없습니다.

`doctor`는 정보 출력 후 종료 코드 1을 반환합니다. `launch_allowed=false`는 범용 실행 차단을 뜻합니다. 제한된 파일 입력 전용 경로와 고정 개발 데모는 별도입니다. `vmctl run`도 종료 코드 1로 거부합니다. `--force` 같은 우회 기능은 없습니다. `tools/check.py`가 검증에 성공하면 종료 코드 0입니다. Linux x86-64 이외의 백엔드는 미지원으로 표시합니다.

Rust는 `rust-toolchain.toml`, Python은 `.python-version`, uv는 `tools/install_uv.py`에 버전을 고정했습니다. Cargo/uv lockfile을 포함합니다. 새 환경에서는 공식 Rust 배포판과 Python을 먼저 준비해야 합니다. uv 설치 스크립트는 검토한 버전의 공식 릴리스만 다운로드하고 고정 SHA-256을 검증한 뒤 `.tools/bin`에 설치합니다. CLI는 Python 표준 라이브러리를 사용합니다. GUI는 호스트의 GTK 4, PyGObject, python3-cryptography가 필요합니다. Rust 직접 의존성은 kvm-ioctls/kvm-bindings/libc/sha2/chacha20poly1305/zeroize이며 전이 의존성까지 잠금 파일과 체크섬 기록에 연결했습니다.

일상 데모는 release 빌드를 사용합니다. `secure-demo`는 관리자·감시자·격리 워커 경로로 고정 Linux를 한 번 부팅하고 폐기합니다. systemd 사용자 세션, cgroup v2, bubblewrap 및 `/dev/kvm` 접근이 필요합니다. `dev-*`는 이러한 OS 격리 경로를 사용하지 않습니다.

```bash
cargo build --offline --locked --release -j1
target/release/vmctl secure-demo
```

현재 기본 이미지는 공식 서명을 확인한 Linux 6.18.68 최소 구성입니다. `secure-selftest`는 감시자 정지 등 장애 주입을 포함하며 일상 데모가 아닙니다. 의도적인 OOM 시험은 기본 검사에서 제외했습니다.

## 테스트와 피드백을 기다립니다

다양한 환경에서 많은 테스트와 피드백을 부탁드립니다. 현재 개발 환경에서는 실제 악성코드 샘플을 확보하지 못해 실제 악성코드를 이용한 시험은 진행하지 못했습니다. 지금까지의 검증은 자체 제작한 무해한 합성 입력을 중심으로 진행했으며, 실제 악성코드에 대한 격리 안전성은 아직 검증되지 않았습니다.

앱 호환성, 메모리 사용량, 격리 동작 등을 테스트하셨다면 [GitHub Issues](https://github.com/youban081/my_vm/issues)에 결과를 알려주세요. 사용 환경, 재현 순서, 기대한 동작과 실제 결과를 함께 적어주시면 개선에 도움이 됩니다. 실제 악성코드 시험은 별도로 분리된 전용 분석 장비에서만 진행해 주세요. 제보에는 악성코드 파일이나 개인정보, 비밀번호 등 민감한 정보를 첨부하지 마세요.

## 라이선스

이 프로젝트에서 작성한 코드와 문서에는 [MIT 라이선스](LICENSE)를 적용합니다. Linux 커널, Wine, Ubuntu 패키지와 그 밖의 외부 구성요소는 각각의 라이선스를 따릅니다. [제3자 고지 안내](licenses/README.md)와 [고지 원문 모음](licenses/THIRD_PARTY.zip)을 참고하세요. 게스트 바이너리와 별도 Wine 소스 묶음은 이 저장소에 포함하지 않습니다.
