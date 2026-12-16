# my_vm 오픈소스 고지 자료

`THIRD_PARTY.zip` 안의 `index.json`은 패키지 이름·버전·출처·입력 해시와 관련 문서를 연결합니다. 원문은 `texts/<SHA-256>.txt`에 중복 없이 보관합니다. Ubuntu의 공통 라이선스 참조는 Common licenses에서 찾을 수 있습니다. 준비 과정에 사용한 패키지도 포함하므로 목록의 모든 파일이 실행 이미지에 들어가는 것은 아닙니다.

별도 `my-vm-wine-sources.zip`에는 Ubuntu의 Wine과 libz-mingw-w64 소스 두 세트가 들어 있습니다. 각각 원본 소스, 배포판 변경 내역, 서명된 .dsc를 함께 보관합니다. 버전과 해시는 config/wine-sources.json에 있습니다. Wine 런타임 생성 과정에서 64비트 구성요소를 선택하고 PE 디버그 심벌을 제거한 뒤 SquashFS로 묶습니다. 실제 생성 규칙과 파일별 해시는 동봉한 tools/wine_runtime.py와 guest/analysis/wine-runtime.json에 있습니다. 원본 소스 패키지는 변경하지 않았습니다.

이 자료는 공개 배포 승인이나 전체 프로젝트의 완전한 소스 제공을 의미하지 않습니다. Linux 커널, 기타 라이브러리, 로컬 패치, 빌드 설정과 전달 방식에 대한 검토가 남아 있습니다.
