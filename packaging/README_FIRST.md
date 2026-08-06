# NetVerify Studio Portable

이 배포물은 Windows 11 x64용 portable one-dir 패키지다. 설치 프로그램, Windows
Service, Recovery Watchdog, WSL, Linux VM 또는 컨테이너가 필요하지 않다.

## 시작

1. ZIP의 SHA-256을 배포 기록과 대조한다.
2. ZIP 전체를 사용자 쓰기가 가능한 로컬 고정 디스크 폴더에 압축 해제한다.
3. `nvs-bundle.exe verify .`로 파일·manifest·dependency/license 목록을 확인한다.
4. `NetVerifyStudio.exe`를 실행한다.

CLI는 `nvs.exe`, Engine/worker/storage 진입점은 각각 `nvs-engine.exe`,
`nvs-worker.exe`, `nvs-storage.exe`다. 이 파일들은 같은 폴더 구조를 유지해야 하며
개별 실행 파일이나 `_internal` 폴더를 다른 위치로 옮기면 안 된다.

## 데이터 위치

사용자 데이터는 프로그램 폴더에 쓰지 않는다. 기본 위치는
`%LOCALAPPDATA%\NetVerifyStudio`이며, 사용자가 선택한 workspace도 writable local
fixed NTFS/ReFS 경로여야 한다. 네트워크 공유·동기화 폴더·reparse 경로는 workspace로
사용하지 않는다.

## 오프라인 동작

기본 제품 기능은 외부 Linux endpoint나 인터넷 연결을 요구하지 않는다.
FreeRADIUS와 `tac_plus` Linux VM은 출시 상호운용 검증을 위한 선택 oracle일 뿐이며,
없어도 로컬 제품 runtime 오류가 아니다.

`bundle-manifest.json`, `bundle-manifest.sha256` 또는 `licenses/`를 수정한 배포물은
검증에 실패해야 하며 사용하지 않는다.
