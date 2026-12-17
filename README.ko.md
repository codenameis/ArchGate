# ArchGate

[![CI](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml/badge.svg)](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/codenameis/ArchGate)](https://github.com/codenameis/ArchGate/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#라이선스)

[English](README.md) | **한국어**

**Rust Edition 2024 워크스페이스를 위한 Zero-LLM, Zero-Network, Fail-Closed 검증 하네스 및 정적 아키텍처 오케스트레이터입니다.**

ArchGate는 아키텍처 계층 경계 검증, 훅 기반 편집 및 명령 차단, 컴파일러와 테스트 진단 압축을 확률적 LLM 컨텍스트 밖으로 꺼내어 단일 네이티브 바이너리(`6.65 MB` 스트립 릴리스 빌드)로 결정론적으로 집행합니다. 핵심 목표는 기계적으로 차단 가능한 안티패턴과 AI 에이전트 슬롭을 사전 제거해 코드리뷰 비용을 줄이면서, 사람이 읽는 Rust 코드는 깔끔하고 관용적으로 유지하는 것입니다.

- **대상 에디션:** Rust 2024 (`rustc >= 1.100.1`)
- **런타임 특성:** LLM 호출 0건, 네트워크 접근 0건, `build.rs` 0건
- **라이선스:** `MIT OR Apache-2.0`

---

## 도입 배경

기존 LLM 코딩 에이전트는 Rust 저장소를 검증할 때 전체 소스 트리를 컨텍스트에 올려 리뷰하거나, Cargo와 Clippy의 방대한 JSON 출력을 그대로 읽습니다. 두 방식 모두 반복마다 수만 토큰을 소모하면서도 계층 위반, 테스트 약화, 가짜 단언을 놓치기 쉽습니다.

ArchGate는 이 검증을 AST(`syn`), 그래프(`petgraph`), SCIP(`rust-analyzer`), VCS, 1-Shot 진단 압축 파이프라인으로 통합합니다.

1. **실행 전 사전 차단:** `pre-edit` 및 `pre-cmd` 훅이 파일이나 저장소 상태가 바뀌기 전에 메모리에서 정책 위반을 차단함.
2. **인과 기반 신호 압축:** 통과 시 `OK\n`(`3바이트`)만 출력하고, 실패 시 전체 원본 로그를 `.archgate/last_fail.log`에 저장한 뒤 상한이 적용된 핵심 진단만 반환함.
3. **정직한 도구 저하 보고:** 선택적 외부 도구(`ast-grep`, `cargo-nextest`, `cargo-mutants`, `cargo-deny`, `rust-analyzer`)가 미설치된 경우 추측으로 대체하지 않고 `skipped`에 명시함.
4. **FFI/SIMD `allow_unsafe` 크레이트 격리 (`v6.2`):** 일반 크레이트는 `unsafe_code = "deny"` 불변식을 강제하고(`ARCH-UNSAFE-001`), 전용 Leaf FFI/SIMD 크레이트(`crates = [...]`)만 필수 안전 린트와 비차단 `SIG-UNSAFE-SURFACE-001` 감사 좌표 추적 하에 `allow_unsafe = true`를 허용함.
5. **스탠드얼론 무흔적 실행 모드 (`archgate scan`):** `boundaries.toml`이나 `.archgate/`, 훅 설정 없이도 대상 저장소 내부에 어떤 파일도 쓰지 않고 Clippy처럼 단독 실행할 수 있음. `boundaries.toml`이 없는 멀티 크레이트 워크스페이스도 Zero-Config로 형제 크레이트 의존성을 자동 합성함.
6. **아키텍처 자동 추론·명세 드리프트 감사·설계 계약 (`v0.2.0`):** `infer` / `init --infer`로 초기 `boundaries.toml` DAG를 추론하고, `vet`으로 명세-코드 드리프트를 점검하며, `SessionStart`에 `map`을 주입하고 `contract <FILE>` 및 `pre-edit` 인메모리 검사(`ARCH-FROZEN-001`)에 `[[decisions]]`·`rationale`·`frozen = true`·기한 제한 `[[waivers]]` 근거(`[why: ...]`)를 자동 연결함.

---

## 토큰 및 컨텍스트 절감 벤치마크

ArchGate 저장소 자체(`src/` `53`개 파일 / `15,210` LOC / `473,758 B`, `src/`+`tests/` `67`개 파일 / `18,689` LOC / `593,484 B`)를 대상으로 모든 외부 도구를 활성화한 상태에서 실측한 결과입니다 (`rustc 1.100.1`, `clippy`, `rust-analyzer 1.100.1`, `cargo-nextest 0.9.152`, `ast-grep 0.51.4`, `cargo-deny 0.22.3`).

> **토큰 환산 기준:** 코드 토크나이저 표준 추정치(약 4 UTF-8 바이트당 1토큰)를 적용해 `Est. Tokens = ceil(Bytes / 4)`로 계산했습니다. 모든 바이트 수치는 `stdout + stderr` 합산 기준입니다.

### 정상 통과 시 검증 비교

| 검증 시나리오 | 기존 방식 (`바이트 / 추정 토큰`) | ArchGate (`바이트 / 추정 토큰`) | 절감률 |
| :--- | ---: | ---: | ---: |
| **소스 아키텍처 및 응집도 감사** (`53`파일) | `473,758 B` (`~118,440`) | `130 B` (`~33`) | **99.97%** |
| **전체 소스 + 테스트 감사** (`67`파일) | `593,484 B` (`~148,371`) | `130 B` (`~33`) | **99.98%** |
| **빠른 피드백 게이트** (`clippy` JSON) | `89,384 B` (`~22,346`) | `3 B` (`~1`) | **>99.99%** |
| **전체 테스트 및 문서 게이트** (`clippy`+`nextest`+`doc`) | `186,078 B` (`~46,520`) | `3 B` (`~1`) | **>99.99%** |
| **전체 리뷰 + 검증 사이클** | `659,836 B` (`~164,959`) | `133 B` (`~34`) | **99.98%** |

### 실패 경로 신호 압축 (수정 전 자가 감사 실측)

결함이 존재할 때도 터미널 출력을 상한 내로 압축하고 원본은 `.archgate/last_fail.log`에 보존합니다.

| 실측 시나리오 | 기존 원본 출력 | ArchGate 압축 출력 | 절감률 |
| :--- | ---: | ---: | ---: |
| **공급망 라이선스 실패** (`cargo deny`) | `79,926 B` (`~19,982 tok`) | `55 B` (`~14 tok`) | **99.93%** |
| **SCIP 감사 결함 27건** (응집도 17, 위생 10) | `473,758 B` (`~118,440 tok`) | `5,727 B` (`~1,432 tok`) | **98.79%** |

<details>
<summary>재현 가능한 벤치마크 명령어 (PowerShell)</summary>

```powershell
# 기존 원본 Cargo 출력 측정
cargo clippy --workspace --all-targets --message-format=json -- -D warnings
cargo nextest run --workspace --no-fail-fast
cargo doc --no-deps --message-format=json -p archgate

# ArchGate 릴리스 파이프라인 실행
.\target\release\archgate.exe --root . boundary --full
.\target\release\archgate.exe --root . fast --workspace
.\target\release\archgate.exe --root . verify --workspace
.\target\release\archgate.exe --root . audit --full-repo --scip on --format agent
```

</details>

---

## 아키텍처

ArchGate는 [boundaries.toml](boundaries.toml)에 선언된 **5-Zone 단방향 DAG**를 스스로에게 적용합니다. 모든 `.rs` 파일은 450줄 이하로 유지되며, `mod.rs`와 수평 유틸리티 파일(`types.rs`, `utils.rs` 등)을 전면 금지합니다.

| Zone | 소속 모듈 | 허용 의존성 | Zone 내부 참조 |
| :--- | :--- | :--- | :---: |
| **L0_core** | `policy`, `workspace` | 없음 | 허용 |
| **L1_syntax_vcs** | `vcs`, `graph` | `L0_core` | 금지 |
| **L2_engines** | `guard`, `boundary`, `compressor`, `scip`, `git_history`, `scaffold` | `L0_core`, `L1_syntax_vcs` | 금지 |
| **L3a_analysis** | `cohesion`, `audit` | `L0_core` .. `L2_engines` | `audit -> cohesion` |
| **L3b_shell** | `cli`, `main` | `L0_core` .. `L3a_analysis` | 허용 |

- **L0_core:** 정책 파싱, Zero-Config 합성, 인메모리 편집 재구성, Path Jail, 무프로세스 Git OID 및 `tree_sha256` 계산.
- **L1_syntax_vcs:** 임시 인덱스 기반 무오염 Git/No-Git diff, 동적 `FileRole` 그래프, AST 테스트 잠금 및 Ironclad 규칙 검사.
- **L2_engines:** 훅 방화벽, 아키텍처/순환/DDD 검사, 1-Shot 진단 압축기, 순수 Rust SCIP 디코더, Git 이력 분석, 17종 템플릿 배포.
- **L3a_analysis:** `COH-001..004` 응집도 엔진, 산탄총 수술 공변경 및 핫스팟 함수 상관 분석, 코드 위생, 단방향 베이스라인 래칫.
- **L3b_shell:** CLI 파싱(`clap`), `BufWriter` 출력, 고속 훅 라우팅, 복합 검증 파이프라인 조합.

### 아키텍처 거버넌스 (`boundaries.toml`, `v0.2.0`)

`boundaries.toml`은 기존 설정과 하위 호환되는 설계 근거 및 동결 거버넌스를 지원합니다:
- **`frozen = true`:** 안정화된 Zone의 수정을 차단합니다(`pre-edit` 및 `boundary`에서 `ARCH-FROZEN-001` 발동).
- **`rationale`, `forbid_reasons`, `[[decisions]]`:** 경계가 존재하는 이유를 선언해 `ARCH-001`, `ARCH-UNSAFE-001`, `ARCH-FROZEN-001` 진단에 `[why: ...]` 근거를 자동 부착하고 `contract`/`map`에 노출합니다.
- **`[[waivers]]`:** 범위 글롭(`scope`), 사유(`reason`), 선택적 UTC 만료일(`expires = "YYYY-MM-DD"`, 만료 시 `WAIVER-EXPIRED`)을 가진 임시 예외를 선언하고 `vet`으로 미사용·만료 여부를 점검합니다.

---

## 빠른 시작

### 설치

#### 사전 빌드 바이너리 설치 (권장)

Windows(`x86_64`), Linux(`x86_64`), macOS(`aarch64`/`x86_64`)용 릴리스 바이너리와 `SHA256SUMS.txt`가 [GitHub Releases](https://github.com/codenameis/ArchGate/releases)에 배포됩니다.

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.ps1 | iex
```

보조 도구 6종(`just`, `ast-grep`, `cargo-nextest`, `cargo-mutants`, `cargo-deny`, `rust-analyzer`) 함께 설치:

```powershell
.\scripts\install.ps1 -WithTools
```

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.sh | sh
```

보조 도구 함께 설치:

```bash
sh scripts/install.sh --with-tools
```

#### 소스에서 직접 빌드 (Rust `>= 1.100.1`, Edition 2024)

```bash
# GitHub에서 바로 설치
cargo install --locked --git https://github.com/codenameis/ArchGate

# 로컬 클론에서 설치
cargo install --locked --path .
```

### 전역 상시 전수검사 모드 (`ARCHGATE_FULL_SCAN=1`)

한 번 설치해 두고 다른 Rust 프로젝트들에서도 별도 플래그 없이 상시 전수검사로 사용하려면 환경변수를 설정합니다.

**Windows (PowerShell):**

```powershell
# 전역 설치 + User PATH 및 ARCHGATE_FULL_SCAN=1 환경변수 등록
.\scripts\install.ps1 -FromSource -FullScan
```

또는 환경변수만 수동 등록:

```powershell
[Environment]::SetEnvironmentVariable("ARCHGATE_FULL_SCAN", "1", "User")
```

**Linux / macOS:**

```bash
export ARCHGATE_FULL_SCAN=1
```

`ARCHGATE_FULL_SCAN`이 활성화(`1`, `true`, `yes`, `on`, `full`)되면 인자 없는 기본 실행이 자동으로 전수검사로 동작합니다.

| 명령어 | 기본 동작 (미설정) | `ARCHGATE_FULL_SCAN=1` 적용 시 | 명시적 우선순위 덮어쓰기 |
| :--- | :--- | :--- | :--- |
| `archgate boundary` | `--diff` (변경분) | `--full` (저장소 전체) | `--diff` |
| `archgate fast` | dirty 패키지 | `--workspace` | `-` |
| `archgate verify` | dirty + 역의존 | `--workspace` | `-` |
| `archgate audit` | `--touched-only` | `--full-repo` | `--touched-only` |
| `archgate hook stop` | diff 경계 검사 | 전체 경계 검사 | `-` |

### 스탠드얼론 무흔적 실행 (`archgate scan`)

대상 저장소 내부에 설정이나 상태 파일을 쓰지 않고 Clippy처럼 독립 실행할 수 있습니다.

```bash
# 전체 저장소 스탠드얼론 검사 (기본 범위: full, 저장소 내부 쓰기 0건)
archgate scan path/to/repo

# 변경분 diff 검사, JSON 출력, 외부 베이스라인 지정
archgate scan . --diff --format json --baseline ~/archgate-baseline.json
```

- **저장소 무오염:** 대상 저장소 안에 `.archgate/` 디렉터리나 설정 파일을 만들지 않습니다. AST 캐시는 OS 사용자 캐시 디렉터리(Windows: `%LOCALAPPDATA%\archgate\cache\<hash>\ast_cache.json`, Linux/macOS: `$XDG_CACHE_HOME/archgate/cache/<hash>/ast_cache.json`)에 분리 저장되며, `--no-cache` 또는 `--stateless` 지정 시 캐시도 쓰지 않습니다.
- **기본 전역 검사:** 별도 옵션이 없으면 워크스페이스 전체를 검사하며, `--diff` 지정 시 변경 파일만 검사합니다. 경계 위반이 있으면 종료 코드 `1`로 종료하고, `audit` 좌표만 검출되면 종료 코드 `0`을 유지합니다.
- **멀티 크레이트 Zero-Config 합성:** `boundaries.toml`이 없는 멀티 크레이트 워크스페이스에서도 형제 크레이트 간 의존성을 자동 합성해 오탐 없이 검증합니다.

### 기본 워크플로

```bash
# 0. 초기 boundaries.toml DAG 자동 추론 (또는 `archgate init --infer`로 함께 배포)
archgate infer

# 1. 워크스페이스 Zone 지도 및 특정 파일의 수정 전 계약 확인
archgate map --format text
archgate contract src/lib.rs

# 2. 토큰-슬림 하네스 설정 17종 배포 (기존 파일 보존)
archgate init

# 3. 아키텍처, 순환, DDD, Ironclad AST, diff 잠금 및 frozen Zone 검증
archgate boundary --full

# 4. boundary + fmt + clippy JSON + ast-grep 실행 (통과 시 3바이트 OK\n)
archgate fast --workspace

# 5. fast + nextest/test + doctest + cargo doc 실행 및 검증 영수증 발급
archgate verify --workspace

# 6. 명세 드리프트(`vet`) 및 응집도, 산탄총 수술, 가시성 및 위생 감사 실행
archgate vet --format text
archgate audit --full-repo --scip auto --format agent
```

`boundaries.toml`이나 `.git`이 없는 Rust 크레이트에서도 Zero-Config 폴백으로 자동 동작합니다. 단, 명시적 `--config <FILE>` 경로가 존재하지 않으면 즉시 Fail-Closed 오류로 종료합니다.

---

## 명령어 레퍼런스

### 전역 옵션

- `--root <DIR>`: 대상 워크스페이스 루트 경로 (기본값: `.`)
- `--config <FILE>`: 명시적 `boundaries.toml` 경로 (미존재 시 종료 코드 `1`)
- `--baseline <FILE>`: 외부 `baseline.json` 경로 (스탠드얼론 실행 시 대상 저장소 무오염 유지)
- `--offline`: Cargo 도구에 `--offline --locked`, `rust-analyzer`에 `CARGO_NET_OFFLINE=true` 강제 주입
- `--stateless`: 디스크 AST 캐시와 `.archgate/` 로그 및 영수증 기록 비활성화

### 서브커맨드

| 명령어 | 핵심 역할 | 통과 시 출력 |
| :--- | :--- | :--- |
| `scan` | `[PATH]` 대상 스탠드얼론 무흔적 `boundary` + `audit` 검사 실행 (기본 `full`, `--diff` 선택) | 요약 + 좌표 / JSON |
| `infer` | Cargo/`use` 그래프로부터 계층형 Zone DAG(`L0_core`..`L{k}`, `unsafe` 크레이트 격리) 추론 | `boundaries.toml` (또는 기록 요약) |
| `vet` | `boundaries.toml`과 코드/이력 간 드리프트 검사 (`VET-UNOWNED`, `VET-STALE-*`, `VET-ONE-WAY`, 공변경, 면제) | 드리프트 요약 / JSON |
| `contract` | 파일별 소속 Zone 규칙, 결정사항, Dual-LOC 상한, `pub` 심볼, 역의존 Zone, 공변경 파트너 조회 | 요약 계약서 / JSON |
| `map` | 워크스페이스 Zone 토폴로지, 잠금/`unsafe` 플래그, 근거 및 미소속 단위 렌더링 | 텍스트 / Mermaid / JSON |
| `init` | 내장 하네스 템플릿 17종 배포 및 드리프트 검사 (`--infer`로 `boundaries.toml` 자동 생성) | JSON 요약 |
| `boundary` | 크레이트/Zone DAG, `tarjan_scc` 순환, `DDD-001`, `ARCH-UNSAFE-001`, `ARCH-FROZEN-001`, Ironclad AST, 잠금 검증 | `OK\n` (3 B) |
| `fast` | `boundary`, `cargo fmt --check`, `clippy` JSON, `ast-grep` 실행 | `OK\n` (3 B) |
| `verify` | `fast`, `nextest`/`test`, `--doc`, `cargo doc` 실행 및 영수증 기록 | `OK\n` (3 B) |
| `mutants` | `cargo mutants --in-diff` 실행 및 `MUT-001..003` 판정 | `OK\n` (3 B) |
| `audit` | `COH-001..004`, `SHOTGUN-*`, 위생, `SIG-*` (`SIG-UNSAFE-SURFACE-001`), 베이스라인 래칫 실행 | 1줄 JSON |
| `deny` | `cargo deny check` 실행 및 실패 시 원본 로그 분리 저장 | `OK\n` (3 B) |
| `hook` | 고속 `session-start`, 인메모리 아키텍처 `pre-edit`, `pre-cmd`, `post-audit`, `stop` 게이트 | `injectSteps` 또는 0 B |

<details>
<summary>서브커맨드별 상세 플래그</summary>

- `scan`: `[PATH]`, `--diff`, `--no-cache`, `--format <text|json>`, `--checks <all|boundary|audit>`, `--scip <auto|on|off>`, `--git <auto|on|off>`
- `infer`: `--write`, `--force`, `--by <auto|crate|module>`, `--git <auto|on|off>`
- `vet`: `--format <text|json>`, `--window-days <DAYS>`, `--git <auto|on|off>`
- `contract`: `<FILE>`, `--format <text|json>`, `--window-days <DAYS>`, `--git <auto|on|off>`
- `map`: `--format <text|mermaid|json>`, `--git <auto|on|off>`
- `init`: `--check`, `--dry-run`, `--force`, `--infer`, `--toolchain <VER>`
- `boundary`: `--diff` | `--full`, `--max-issues <N>`, `--scope <FILE>`, `--lock-tests`, `--lock-config`, `--unlock-config`, `--snapshot-update`, `--strict-tools`, `--git <auto|on|off>`
- `fast`: `--workspace`, `--max-issues <N>`, `--strict-tools`, `--git <auto|on|off>`
- `verify`: `--workspace`, `--max-fail-lines <N>`, `--max-assert-chars <N>`, `--max-issues <N>`, `--strict-tools`, `--git <auto|on|off>`
- `mutants`: `--mutants-jobs <N>`, `--mutants-timeout <S>`, `--max-mutants <N>`, `--strict-verify`, `--strict-tools`, `--git <auto|on|off>`
- `audit`: `--touched-only` | `--full-repo`, `--top <N>`, `--max-hygiene <N>`, `--window-days <D>`, `--scip <auto|on|off>`, `--write-baseline` | `--diff-baseline`, `--unlock-config`, `--strict-tools`, `--git <auto|on|off>`, `--format <agent|human>`
- `deny`: `--strict-tools`
- `hook`: `<pre-edit|pre-cmd|post-audit|session-start|stop>`, `--block-exit-code <N>`, `--input <FILE>`

</details>

### 종료 코드

| 코드 | 의미 |
| :---: | :--- |
| `0` | 게이트 통과, 또는 3/3 `ESCALATION.json` 조건 충족으로 `hook stop` 승인 |
| `1` | 아키텍처, 린트, 테스트, 설정, 드리프트 위반 또는 권한 없는 플래그 거부 |
| `2` | 훅 차단(`pre-edit`, `pre-cmd`, `stop`) 또는 변이 테스트 실패(`MUT-001`/`MUT-002`) |

---

## 보안 및 Fail-Closed 불변식

- **에이전트 잠금 모드 (`ARCHGATE_AGENT=1`):** `lock_tests`와 `lock_config`를 강제 활성화하고 `--unlock-config`, `--snapshot-update`, `--write-baseline`, `init --force`를 종료 코드 `1`로 즉시 거부함.
- **정규화 Path Jail:** 아직 생성되지 않은 대상 파일도 디스크 상 가장 깊은 조상 디렉터리를 정규화해 `..` 탈출, 심볼릭 링크, Windows NTFS 정션 우회를 차단함.
- **Write-Once 범위 계약:** `.agents/.state/scope_contract.json`은 현재 `head_oid`와 정확히 일치해야 하며, 글롭 와일드카드(`*`)와 동일 커밋 내 덮어쓰기를 차단함.
- **무프로세스 명령 방화벽:** 따옴표/이스케이프, 파이프 셸, `eval`, 명령 치환, 컴파일러 우회 환경변수(`RUSTFLAGS`, `RUSTC_WRAPPER`), 보호 파일 리다이렉션 및 최대 4단계 중첩 `-c`/`-e`를 스캔함.
- **3/3 Stop 서킷브레이커:** `.archgate/verified_receipt.json`의 `tree_sha256`가 일치할 때까지 미검증 변경을 차단하며, 3회 연속 실패 후 일치하는 `failed_rule`이 기록된 `ESCALATION.json`만 예외 승인함.
- **무오염 저장소 유지:** 미추적 파일 diff 추출 시 임시 `GIT_INDEX_FILE` 복사본만 사용해 실제 `.git/index`의 SHA-256을 1바이트도 변경하지 않음.

---

## 기여 안내

5-Zone 아키텍처 규칙과 PR 전 검증 절차는 [CONTRIBUTING.md](CONTRIBUTING.md), 버전별 변경 내역은 [CHANGELOG.md](CHANGELOG.md), 보안 취약점 비공개 제보 절차는 [SECURITY.md](SECURITY.md)를 참고해 주시기 바랍니다.

## 라이선스

[Apache License, Version 2.0](LICENSE-APACHE) 또는 [MIT License](LICENSE-MIT) 중 선택하여 사용할 수 있는 듀얼 라이선스입니다.
