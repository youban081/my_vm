# 게스트 내부 TLS 계획 (다운로드 VM D4)

2026-12-17 작성·갱신. 목표는 다운로드한 내용의 평문이 호스트 쪽 프로세스에 한 번도 나타나지 않게 하는 것이다. 지금은 TLS를 게스트 밖(사용자·네트워크 네임스페이스 안의 제한된 처리기)에서 처리하므로 호스트 쪽 게이트웨이가 평문을 본다. 진행 기록은 [작업 로그](worklog.md)에 남긴다.

## 설계 원칙

- TLS 종단은 다운로드 VM 게스트 안의 C23 프로그램(`guest/apps/tls-probe.c`)이다. 호스트 쪽은 암호문 바이트만 중계한다.
- 전송 계층은 둘이다. 게스트 모드는 게스트 커널 TCP로 모의망 443에 접속하고 본문만 표준 출력으로 낸다. 루프백 시험 모드는 fd 0/1로 암호문을 주고받고 응답 전체를 fd 3으로 낸다.
- TLS 1.3만 허용한다. 인증서 체인과 호스트명 검증은 필수다. 실패 시 고정 문구만 출력하고 평문을 내지 않는다.
- 언어 원칙에 따라 게스트 클라이언트는 C, 모의망·세션 관리자 중계는 Rust로 작성한다. 게이트웨이의 기존 Python 코드는 바이트 복사만 추가했다.

## 라이브러리 선정

| 후보 | 판단 |
| --- | --- |
| **Mbed TLS 3.6 LTS (Ubuntu `libmbedtls-dev` 3.6.5-0.1ubuntu2)** | **선택.** C, 정적 링크, TLS 1.3 지원, LTS 지원(2027년 3월까지). 기존에 쓰는 Ubuntu 서명 색인 → 패키지 해시 체인으로 검증할 수 있다. |
| BearSSL 0.6 | 제외. 마지막 릴리스가 2018년이고 TLS 1.3이 없다. |
| 호스트 OpenSSL을 게스트에 복사 | 제외. 크기가 크고 게스트 메모리 예산(24 MiB)에 맞지 않는다. |

- CVE-2026-25835: 처음 이 문서에 "TLS 1.2 서명 알고리즘 검사 문제"라고 적은 것은 틀렸다. Ubuntu 보안 추적기 요약은 "3.6.6 이전 Mbed TLS가 의사난수 생성기 시드를 잘못 사용한다"이고, Red Hat 버그 제목은 "PSA random generator cloning"이다. 즉 난수 생성기를 초기화한 뒤 프로세스가 복제(fork)될 때 부모와 자식이 같은 난수를 낼 수 있는 문제로 읽힌다. 고정한 Ubuntu 3.6.5-0.1ubuntu2 패키지는 2026년 1월 빌드라 수정 전 버전이다. 2026-12-17 기준 이 컴퓨터의 resolute, resolute-updates, resolute-security 색인에는 더 새 `libmbedtls-dev`가 없다. Ubuntu CVE 페이지는 이번에 응답하지 않아 상태를 직접 확인하지 못했다. 게스트 클라이언트는 단일 프로세스이고 fork하지 않으며, 커널 난수에 호스트 시드를 더해 개인화하므로 영향은 낮다고 판단한다. 다만 해결로 표시하지 않고 남은 위험으로 둔다. 수정판이 Ubuntu에 들어오면 고정을 갱신하고, 늦어지면 업스트림 3.6.6 원본(공식 서명 검증)으로 바꾸는 것을 다음 작업으로 둔다.
- 신뢰 앵커는 Ubuntu `ca-certificates` 20261130ubuntu0.26.04.1의 Mozilla 인증서 112개를 이름순으로 이어 붙인 묶음이다(유지보수 스크립트는 실행하지 않음).

## 단계

| 단계 | 내용 | 상태 |
| --- | --- | --- |
| G1 공급망 | `tools/prepare_guest_tls.py`가 서명된 Ubuntu 색인으로 두 패키지를 고정(`config/guest-tls-ubuntu.json`)·검증·추출하고 CA 묶음 해시를 기록 | **완료** (2026-12-17) |
| G2 클라이언트 | `guest/apps/tls-probe.c` 정적 링크(경고 금지·`-fanalyzer`), 루프백 시험 5건(`tools/check_guest_tls.py`): 정상 TLS 1.3, 신뢰하지 않는 CA, 잘못된 호스트명, TLS 1.2 전용 서버, 잘못된 인수 | **완료** (2026-12-17) |
| G3 시간·난수 | 게스트에 믿을 시계가 없다. 처음 계획(`ID1` 페이지 확장, PID 1의 `clock_settime`)은 쓰지 않았다. 대신 게스트 클라이언트가 모의망 HTTP로 `GET /tls-target`을 보내면 세션 관리자가 게이트웨이에 고정 요청 `TLS1`을 보내고, 게이트웨이가 `시각\n호스트\n경로\n64자리 16진 시드\n`을 돌려준다. 클라이언트는 각 필드를 검사하고, 시각은 링크된 `time()` 재정의(호스트 시각 + 단조 시계 경과)로 인증서 유효기간 검사에만 쓰며, 시드는 DRBG 개인화 문자열에 더한다. 커널 시계와 난수 풀은 건드리지 않아 PID 1 변경이 없다. | **완료** (2026-12-17) |
| G4 암호문 중계 | 모의망(Rust)에 TCP 443 스트림 1개를 추가했다. 내용은 해석하지 않고 순서·창·한도(상향 64 KiB, 하향 512 KiB, 대기열 64 KiB, 조각 16 KiB)만 검사한다. vCPU가 네트워크를 기다리며 멈추지 않도록, 하향 데이터는 게스트가 UDP 4433으로 보내는 빈 "poke"(2 ms에서 100 ms까지 늘리는 간격, 20초 무응답이면 포기)에 실려 나간다. 세션 관리자는 프레임마다 상향 암호문을 `U`로 넘기고(`K`/`E` 응답), 여유가 있으면 `D`로 하향을 요청한다(`D`+바이트 또는 `E`). 네임스페이스는 wg0에 묶인 TCP 소켓을 열어 파일 서술자로 넘기고, 호스트 쪽은 그 소켓과 관리자 사이에서 바이트만 옮긴다. 기존 고정 응답 경로(`GET1`, 모의망 `V`, `/release`)는 지웠다. | **완료** (2026-12-17) |
| G5 이미지 | `tools/prepare_download_image.py`가 고정 해시를 확인한 `analysis.cpio.xz` 뒤에 결정적 cpio(클라이언트 `/usr/bin/tls-fetch`, CA 묶음 `/etc/ssl/my_vm-ca-bundle.pem`)를 이어 `download.cpio.xz`를 만들고 해시를 `crates/backend-kvm/src/download_hash.rs`에 고정한다. 분석 이미지는 바뀌지 않는다. 새 VM 종류 `Download`(작업자 이름 `download`, 24 MiB, 송신 프레임 한도 4096). 표본은 고정 실행기 `#!/bin/sh\nexec /usr/bin/tls-fetch\n`이며 세션 관리자가 해시를 확인한다. 증거: [download-image.json](evidence/download-image.json). | **완료** (2026-12-17) |
| G6 실측 | 오프라인: `tools/check_download_stream.py`(`make test-download`에 포함)가 같은 경로를 루프백 `openssl s_server`(임시 인증서)에 연결한다. 게스트가 alert 48(unknown_ca)로 거부하고, 아무것도 전달하지 않고, VM이 폐기됨을 확인했다. 실제: `MY_VM_LIVE_VPN=1 make test-download-vpn` 연속 6회 통과(관측기 일시 실패 1회 이후, 아래 참고). 게스트가 archive.ubuntu.com과 TLS 1.3을 맺고 98바이트를 받았고, 세션 관리자가 해시를 확인했다. 호스트 중계 바이트 상향 483·하향 5718, 평문 표식(요청 경로, `Host: `, `HTTP/1.1 200`, `Content-Length`, `Origin: Ubuntu` 등) 0건. 두 번째 VM은 서버의 첫 암호문을 넘긴 뒤 운반 경로를 끊었고(게스트는 이미 암호화된 요청을 보낸 상태), 끊은 뒤 들어온 바이트 0, 전달 없음, 폐기 확인. 작업자 최고 메모리 24,285,184 B(한도 128 MiB). | **완료** (2026-12-17) |

## GUI URL 다운로드 이전 (2026-12-17, 사용자: "너가 추천하는 방법으로 진행 해줘")

- `--fetch-url`도 이제 같은 경로를 쓴다. 게이트웨이는 사용자 URL을 검사(`validate_https_url`)한 뒤 호스트·경로를 `/tls-target` 응답에 넣고, 새 명령 `vmctl secure-fetch-url`(VM 종류 `Download`, 세션 모드 `fetch-url`)을 실행한다. 네임스페이스는 TCP만 열고, 세션 관리자는 VM 폐기를 확인한 뒤에만 DLF1 봉투를 내놓으며, 게이트웨이는 터널 삭제와 관측기 요약을 받은 뒤에만 봉투를 GUI로 넘긴다. GUI 코드는 바뀌지 않았다.
- **64 KiB 결과 통로**: 분석 이미지의 init은 표준 출력 결과를 8 KiB로 제한한다. 다운로드 이미지만 같은 `init.c`를 `-DOUTPUT_MAX=65568U`로 빌드해 `/init`을 교체한다(`tools/prepare_download_image.py`가 원래 cpio를 읽어 그대로 재구성되는지 확인한 뒤 교체). `app.h`·`sample.h` 수정은 줄 수를 유지해 분석 init 바이너리가 바이트 단위로 같다(`require()`가 `__LINE__`을 기록하므로 줄 수가 바뀌면 고정 해시가 바뀐다).
- **성공 확인 꼬리표**: 처음 연결해 보니 게스트가 인증서를 거부하면 오류 문구("TLS refused: certificate")가 결과 파일(표준 출력과 표준 오류 공유)로 나가고, 세션 관리자가 그 25바이트를 다운로드 본문으로 봉인했다. 지금은 게스트 모드에서 오류를 출력하지 않고, 성공 시 본문 뒤에 SHA-256 32바이트를 붙인다. 세션 관리자는 꼬리표가 맞을 때만 받아들이고(고정 시험의 98바이트 수신도 같음) 꼬리표를 떼고 봉인한다. 단위 시험이 오류 문구, 잘린 본문, 뒤집힌 바이트, 빈 본문을 거부하는지 확인한다.
- 사용자 URL 본문은 형식(셸·ELF)을 검사하지 않고 봉인한다. 기존처럼 GUI 검토 화면이 지원 형식일 때만 분석 VM 인계를 허용한다.
- 다운로드 세션의 감시 시한은 12초에서 45초로 늘렸다(VM 자체 알람은 55초). 실제 VPN 위 TLS 세션이 12초를 넘을 수 있어서다.
- 실측: 서명된 Ubuntu resolute InRelease에 크기·SHA-256이 있는 33,457바이트 파일(8 KiB 통로로는 불가능한 크기)을 `tools/check_download_url_live.py`로 받아 해시 일치를 확인했다. `make test-download-vpn`에 포함했고 2회 연속 통과했다. 오프라인 종단 시험도 `secure-fetch-url`로 같은 거부 경로와 "봉투 없음"을 확인한다.
- 게이트웨이의 제한된 TLS 처리기는 이제 출구 확인(1.1.1.1)과 DoH 이름 조회에만 쓴다. 이 둘은 고정 주소에 대한 게이트웨이 자체 점검이고 사용자 파일이 아니다.

## 2026-12-17 후속 업그레이드 (Mbed TLS 3.6.6 및 1 MiB 청크 통로)

- **CVE-2026-25835 해소**: 공식 GitHub 릴리스 `mbedtls-3.6.6.tar.bz2`(SHA-256 `8fb65fae8dcae5840f793c0a334860a411f884cc537ea290ce1c52bb64ca007a`, [config/guest-tls-upstream.json](../config/guest-tls-upstream.json))를 검증 후 `-Os -fstack-protector-strong -D_FORTIFY_SOURCE=3 -ffunction-sections -fdata-sections`로 정적 빌드해 이전 Ubuntu 3.6.5 패키지를 대체했다. 정적 클라이언트 크기가 813,480 B → **518,280 B**로, `download.cpio.xz`가 1,371,696 B → **1,259,640 B**로 줄었다.
- **1 MiB 청크 다운로드 통로**: `tls-probe.c`의 `BODY_LIMIT`와 `download-init`의 `OUTPUT_MAX`를 **1 MiB**(1,048,576 B + 32 B SHA-256 꼬리표)로 확장하고, `backend-kvm`(`Mode::Download`)·`session-manager`·`download_gateway.py` 구간을 64 KiB `WOUT` 청크 전송으로 전환해 `SOCK_SEQPACKET` 기본 버퍼 한도(212 KiB)와 `RLIMIT_MEMLOCK` 제약을 안전하게 준수했다. `netsim` 하향 스트림 상한은 1.5 MiB, 프레임 상한은 8,192로 조정했다.

## 남은 일

- 관측기 불변식 실패 1회(`wg_tcp_other`, `wg_unexpected_dst`)는 원인을 확인하지 못했다. 공유 VPN 출구로 들어온 요청하지 않은 패킷과 커널의 RST 응답이라는 가설에 맞춰 이 둘만 따로 센다(`wg_unsolicited_inbound`, `wg_rst_to_unsolicited`). 숨기지 않는다: 보고서(`unsolicited_inbound_packets`, `kernel_rst_to_unsolicited`)에 항상 기록하고, 0이 아니면 실행 출력에 "investigate if this repeats" 안내를 낸다. 우리 쪽에서 시작한 그 밖의 예상 밖 목적지나 포트는 여전히 실패다. 다시 나타나면 원인을 조사한다.

고정 시험 대상과 GUI의 사용자 URL 다운로드 모두 게스트 내부 TLS로 동작한다. 범위는 한 VPN 프로필·한 네트워크에서의 실측이다.
