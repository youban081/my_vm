# 보완·개선·추가 계획 (2026-12-17)

작성 기준: 2026-12-17 저장소 상태(main `55aa989` + 미커밋 다운로드 VM 작업). AGENTS.md 원칙(Linux 우선·Windows 마지막, VM 한 번에 하나, 합성 무해 입력만, 미구현 SEC/FUNC 항목은 통과로 표시하지 않음)을 따른다. 작업 내용과 이유는 [작업 로그](worklog.md)에 남긴다.

**언어 원칙(사용자 요청)**: 새로 만드는 도구와 기능은 가능하면 Rust(표준 라이브러리 우선, 외부 의존성 추가 없음)나 C23으로 작성한다. 기존 Python 코드(GTK4 UI, 시험 도구)는 유지하며 작은 수정만 한다. 향후 Python 검사 도구를 바꿀 때는 Rust 이전을 먼저 검토한다.

## 1. 현황 점검에서 확인한 사실

| 항목 | 확인 내용 | 근거 |
| --- | --- | --- |
| 24시간 무작위 회귀 시험 | 00:24 KST 시작, 8/288회차 완료·실패 0건. 01:07 KST 호스트 종료로 9회차 도중 서비스가 정지됐고 종료 기록(`complete`/`failed`)이 없다. **전체 완료가 아니다.** 판정 결과가 문서에 기록되지 않았다. | `evidence/extended-20261217/day.jsonl`, 사용자 서비스 저널 |
| 시험 도구의 종료 기록 | `fuzz_soak.py`는 예외 시 `failed`만 남기고 SIGTERM(호스트 종료·서비스 정지)에는 아무것도 남기지 않는다. 로그만으로 "중단"과 "진행 중"을 구분할 수 없다. | `tools/fuzz_soak.py` |
| SECURITY.md 정합성 | 비공개 취약점 신고 경로와 지원 버전 표가 없다. "두 모드 모두 인터넷 강제 차단, 이전 전용 출구는 실행 빌드에서 제외"라고만 적혀 있어, 미커밋 작업의 다운로드 VM(`secure-fetch-sim`/`secure-fetch-vpn`, 옵트인 VPN 시험)과 Makefile `test-download-vpn`이 설명되지 않는다. `egress.rs`는 `#[cfg(test)]` 과거 방화벽 시험 전용이고 `secure-egress`는 항상 실패 반환임을 명시하지 않았다. | `SECURITY.md`, `Makefile`, `crates/session-manager/src/lib.rs`, `crates/vmctl/src/main.rs` |
| 실제 인터넷 시험의 실수 실행 위험 | `make test-download-vpn`은 실제 VPN 회선과 외부 HTTPS를 사용하는데 별도 동의 변수 없이 실행된다. | `Makefile` |
| RTM–증거 연결 | 다운로드 VM 경로가 RTM에 행으로 없다. 문서 링크가 깨졌는지 자동 검사하지 않는다(현재는 전부 유효). 공개 문서가 Git 제외 문서를 가리키면 GitHub에서 깨진 링크가 되는데 이를 막는 검사가 없다. | `docs/rtm.md` |
| 문서상 미완료 | 범용 분석, 독립 검토, 게스트 내부 TLS(D4), 라이브 VPN 재실행(AppArmor userns 제한), 커버리지 유도 퍼징, Secure Boot 비활성·원격 증명 없음, Windows 호스트. | `download-vm.md`, `extended-20261217.md`, `rtm.md` |

## 2. 이번 작업에서 진행할 항목 (우선순위 순)

1. **24시간 시험 결과의 정직한 기록** – 8/288 완료·중단을 `extended-20261217.md`, RTM, 진행 기록에 남긴다. 통과로 표시하지 않는다.
2. **`fuzz_soak.py` 보강** – SIGTERM/SIGINT 시 `interrupted` 기록, 로그 판정 모드 `--verdict <log>`(complete/failed/interrupted/incomplete와 완료 회차·누적 반복 수 출력), 단위 시험 추가. 재부팅 후 자동 재개는 하지 않는다(새 바이너리 해시로 다시 시작하는 편이 판정이 명확하다).
3. **SECURITY.md 보완** – 지원 버전 표, GitHub 비공개 취약점 신고 경로, 네트워크 정책을 현재 코드와 맞춤(보안폴더·분석 VM 인터넷 금지 유지, 다운로드 VM은 개발 시험 단계의 옵트인, `secure-egress`는 비활성).
4. **Makefile 안전장치** – `test-download-vpn`에 `MY_VM_LIVE_VPN=1` 명시 동의를 요구한다. 기본 `test-all`에는 넣지 않는다.
5. **문서 링크 검사기(Rust)** – `crates/doc-check`: 존재하는 Markdown의 상대 링크가 실제 파일을 가리키는지, 공개(추적) 문서가 Git 제외 경로를 가리키지 않는지, RTM 각 행에 증거 링크가 하나 이상 있는지 검사한다. `tools/check.py`에 연결한다. 비공개 문서가 없는 공개 클론에서도 동작한다.
6. **RTM에 다운로드 VM 행(DL-01) 추가** – 상태는 "부분 구현"으로 둔다.
7. **통합 검증 실행** – `.tools/bin/uv run --offline --locked --cache-dir .cache/uv python tools/check.py --native`.
8. **공개 전 민감 정보 감사 후 푸시** – 이메일, 실명, 호스트명, 홈 경로, 키·토큰·VPN 설정, 공인 IP, 빌드 산출물(`target/` 등)을 검사한다. 사용자 확인 후 푸시한다.

## 3. 이번에 하지 않고 남기는 항목 (이유)

| 항목 | 남기는 이유 | 선행 조건 |
| --- | --- | --- |
| 24시간 시험 재실행 | **하지 않음(사용자 결정, 2026-12-17).** 기존 결과는 8/288회차 미완료로 유지하며 통과로 표시하지 않는다. | 사용자가 다시 요청할 때만. 필요하면 짧은 퍼징(`make fuzz-long`, 기본 60초)으로 회귀만 확인 |
| 게스트 내부 TLS(D4) | TLS 라이브러리·CA 번들의 공급망 검증과 게스트 이미지 재빌드가 필요하다. 2026-12-17: 고정 시험 대상은 완료(G1~G6), GUI URL 경로와 CVE-2026-25835 수정판 고정은 남음([계획](guest-tls-plan.md)). | 공식 배포처·서명 확인, `supply-chain.md` 기록 |
| 라이브 VPN 재실행 | 현재 셸에서 AppArmor `apparmor_restrict_unprivileged_userns=1`로 user namespace가 막힌다. 보안 설정을 완화하지 않는다. | 허용된 실행 컨텍스트에서 사용자가 `MY_VM_LIVE_VPN=1 make test-download-vpn` |
| 커버리지 유도 퍼징 | cargo-fuzz/nightly 등 새 도구 다운로드가 필요하다. | 공급망 검증 후 도입 |
| Secure Boot·원격 증명 | 펌웨어·부팅 설정 변경은 사용자 몫이며 되돌리기 어렵다. | 사용자 결정 |
| 독립 보안 검토 | 외부 검토자가 필요하다. | SECURITY.md의 신고 경로를 통한 외부 피드백 |
| 범용 분석·실제 악성코드 | 별도 물리 분석 장비가 필요하다. | AGENTS.md: 합성 무해 입력만 |
| Windows 게스트·호스트 | 사용자 지시로 마지막 순서. | Linux 항목 정리 후 |
