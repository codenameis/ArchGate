# ArchGate

[![CI](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml/badge.svg)](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/codenameis/ArchGate)](https://github.com/codenameis/ArchGate/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#기여-안내-및-라이선스)

[English](README.md) | **한국어**

**Rust Edition 2024 워크스페이스를 위한 결정론적 정적 아키텍처 하네스, 신뢰 경계 게이트, 문맥 슬라이서이며 선택적 로컬 3B SLM 트리아지 사이드카를 지원합니다.**

ArchGate는 저장소 무결성, 컴파일러 린트, 계층 DAG, 보상 해킹 방지 AST 규칙, Mermaid 설계 대조를 단일 네이티브 바이너리(`13.35 MB` / `13,995,520 B` 스트립 릴리스 빌드)로 집행합니다. 기계적으로 판별 가능한 결함을 로컬에서 먼저 반려하여 프런티어 LLM 풀리뷰 토큰 비용을 줄입니다. 모든 결정론적 검사는 언어 모델이나 네트워크 연결 없이 단독으로 실행되며, 로컬 의미 트리아지는 `--with-local-slm`(또는 `--require-slm`) 플래그를 지정했을 때만 루프백 OpenAI 호환 서버와 통신합니다.

- **대상 에디션:** Rust 2024 (`rustc >= 1.100.1`)
- **런타임 특성:** 결정론적 정적 코어, `--with-local-slm` 기반 선택적 루프백 3B SLM 사이드카, `build.rs` 0건
- **라이선스:** `MIT OR Apache-2.0`

---

## 파이프라인 아키텍처

ArchGate는 변경 사항을 5단계 게이트로 순차 검사해 구문, 정책, 구조 위반을 초반에 1~3줄 고밀도 메시지로 반려합니다.

```mermaid
flowchart LR
    Diff["변경 diff / 전체 저장소"] --> T0["Tier 0: 신뢰 경계 잠금<br/>RG-TRUST-001..004<br/>(exit 10)"]
    T0 --> T1["Tier 1: 강제 Clippy<br/>RG-CLIPPY-001..008<br/>(exit 11)"]
    T1 --> T2["Tier 2-A/B/C/D: 정적 그래프<br/>DAG, TCB, COH, RUST, HACK, TEST, MMD<br/>(exit 12 / 13 / 15)"]
    T2 -->|위반| Reject["Tier 4: 인세션 즉시 반려<br/>1~3줄, 최대 10건 + last_fail.log"]
    T2 -->|통과, 결정론 모드| Pass["OK (3바이트) / 선택적 변이 테스트 (exit 14)"]
    T2 -->|통과, --with-local-slm| T3["Tier 3: 로컬 3B SLM 사이드카<br/>RG-SLM-001..004, 40~80줄 슬라이스<br/>루프백 127.0.0.1:8091"]
    T3 -->|에스컬레이션 또는 TCB Fail-Closed| Packet["Tier 4: FrontierReviewPacket<br/>JSON + Markdown, <= 12,000 tok<br/>(--fail-on-escalation 시 exit 16)"]
    T3 -->|전건 정상| Pass
```

- **Fail-Closed 순차 차단:** Tier 0 위반이 1건이라도 발견되면 Clippy나 정적 AST 검사를 실행하지 않고 즉시 종료함.
- **검증 기판 물리 격리:** 보호 설정, 기준 커밋 `#[test]` 함수, 단언문 개수를 Git 기준 상태와 `.rattle-gate/trust.lock`에 대조 검증함.
- **단일 호출 문맥 슬라이싱:** `--with-local-slm` 활성 시 컴파일러가 추출한 `[STATIC_FACTS]`가 결합된 40~80줄 슬라이스만 로컬 3B 모델로 전달하며, 에스컬레이션 대상과 피호출 시그니처만 `FrontierReviewPacket`으로 묶음.

---

## 실측 벤치마크

ArchGate 저장소 자체(`src/` `144`개 파일 / `47,873` LOC / `1,559,409 B`, `src/`+`tests/` `161`개 파일 / `58,429` LOC / `1,942,335 B`)에서 `rustc 1.100.1`, `rust-analyzer 1.100.1`, `cargo-nextest 0.9.152`, `ast-grep 0.51.4`, `cargo-deny 0.22.3`, `cargo-mutants 27.1.0` 환경으로 측정한 수치입니다.

> 토큰 추정치는 UTF-8 `stdout + stderr` 합산 바이트에 `ceil(bytes / 4)`를 적용해 계산했습니다.

### 게이트 출력 압축률

| 워크플로 | 기준 원본 (`바이트 / 추정 토큰`) | ArchGate (`바이트 / 추정 토큰`) | 절감률 | 소요 시간 |
| :--- | ---: | ---: | ---: | ---: |
| **전체 소스 + 테스트 문맥** (`161`파일) | `1,942,335 B` (`~485,584`) | `157 B` (``~40``) | **99.99%** | `40.96s` |
| **빠른 게이트** (`cargo clippy --message-format=json`) | `91,676 B` (`~22,919`) | `3 B` (``~1``) | **>99.99%** | `10.32s` |
| **전체 검증 게이트** (`fast` + `242/242` 테스트 + `--doc` + `cargo doc`) | `1,559,409 B` (`src/` 원본) | `3 B` (``~1``) | **>99.99%** | `74.0s` |

### 자가 감사 정밀도 (Phase 1 & Phase 2 튜닝 전후 비교)

독립 Rattle 설정(`clippy.toml`에 맞춰 `fn_args_max = 6`, `max_prod_loc = 800`, `max_total_loc = 800`)으로 `archgate check --full`을 실행한 결과입니다.

| 검사 / 규칙 ID | 이전 (`629bbe2`) | 1차 정비 (`0ae3b5e`) | 현재 (Phase 1+2) | 비고 |
| :--- | ---: | ---: | ---: | :--- |
| `E0453` (`RG-CLIPPY-008`) | `1,680` | `0` | `0` | `-D` 전환 및 Tier 0 `RG-TRUST-004` 적용 |
| `RG-CLIPPY-007` | 가려짐 | `106` | `src/` `0` (`tests/` `4`) | 복잡도 6건 및 범위 내 6인자 함수 42건 정리, `fn_args_max = 6` |
| `RG-COH-005` (Tramp Data / Clumps) | `49` | `582` | `139` | 모듈 수식 키, `&mut` 싱크, 불투명 핸들 예외 적용 |
| `RG-HACK-005` (침묵 삼킴) | `319` | `82` | `82` | `Option` 폴백 제외 |
| `RG-HACK-004` (가짜 스텁) | `0` | `15` | `0` | 제어흐름 및 변이 비지터 반영 |
| `RG-HACK-003` (테스트 리터럴 교차 일치) | `0` | `4` | `0` | 프로덕션 `const` 리터럴 및 단언 헬퍼 제외 |
| `RG-COH-004` (외부 enum 분기) | `51` | `16` | `0` | `open_enums` DTO/에러 열거형 등록 |
| `RG-COH-003` (구조체 pub 필드) | `797` | `299` | `142` | `public_value_structs` 등록 |
| `RG-COH-002` (LOC / 중첩 / Fan-out) | `39` | `25` | `21` | 하드 상한 `800 LOC` 통일 (권장 `450 LOC`) |
| `RG-RUST-001` (매직 리터럴) | `147` | `122` | `87` | 하위 모듈 역할 판별 수정 |
| `RG-RUST-004` (Stringly-Typed) | `18` | `17` | `8` | `ingress_parser` 하위 모듈 역할 수정 |
| `RG-TEST-002` (고립 테스트) | `14` | `0` | `0` | `Stmt::Macro` 오탐 제거 |
| `RG-COH-001` (금지 모듈명) | `1` | `0` | `0` | 수평 유틸리티 파일명 0건 |

### RTX 3060 Mobile 실모델 검증 (`Nanbeige4.3-3B-Q4_K_M`, 하네스 수정 후)

`NVIDIA GeForce RTX 3060 Laptop GPU` (`6,144 MiB` VRAM, `1,954 -> 5,181 MiB`, `boot 2.09s`, `ORPHAN_LLAMA=0`)에서 `-c 8192 -fa on -ctk q8_0 -ctv q8_0 --reasoning-budget 384` 옵션과 30건 균형 데이터셋(`15 VIOLATION / 15 BENIGN`)으로 측정한 결과입니다.

| 모드 | Acc | EscAcc | FPR | FNR / EscFNR | Cited | FB | `T4_TCB` | `T4_zero_conf` | p50 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `A` (수정 전, 예산 없음 / 구 T4 루브릭) | `73.3%` | `73.3%` | `53.3%` | `0.0% / 0.0%` | `100.0%` | `6` | `50.0%` (`FP 3`) | `0` | `2,958ms` |
| **`A_fixed` (신규 기본 하이브리드)** | **`83.3%`** | **`83.3%`** | **`33.3%`** | **`0.0% / 0.0%`** | **`100.0%`** | **`0`** | **`100.0%` (`6/6`)** | **`0`** | `3,058ms` |
| `B` (수정 전, 예산 `384` / 구 T4 루브릭) | `80.0%` | `80.0%` | `40.0%` | `0.0% / 0.0%` | `100.0%` | `0` | `50.0%` (`FP 3`) | `1` | `10,867ms` |
| **`B_fixed` (전체 Thinking 선택 옵션)** | **`93.3%`** | **`96.7%`** | **`6.7%`** | `6.7%` / **`0.0%`** | `93.3%` | **`0`** | `83.3%` (`FP 0, U 1`) | **`0`** | `10,607ms` |

*(`B_fixed`에서 `S04_V3`는 `UNCERTAIN (0.35)`로 Fail-Closed 에스컬레이션(`esc_fnr=0.0%`)되었으며, 인용 미스 `2`건은 인접 줄을 지목했습니다.)*

설치된 `archgate.exe` E2E 검증 결과(자동 기동 사이드카, `ORPHAN_LLAMA=0`):

| E2E 시나리오 | 종료 코드 / 시간 | 패킷 추정 토큰 | 관측된 SLM 결과 |
| :--- | :---: | :---: | :--- |
| `bug_fixture_v2` | `16` / `28.58s` | `974` | 정상 `Option::unwrap_or(0)` 미전송(`0` 오탐), `parse_payment_cents` `VIOLATION (conf=0.95, esc=True, cited=8)`, `read_u16_le_buggy` `VIOLATION (conf=0.97, esc=True, cited=2,5,6)` (폴백 `0`건) |
| `sound_tcb_fixture` | `0` / `24.91s` | `372` | `slm_status=PASSED`, `read_u16_le_sound` `BENIGN (conf=0.98, esc=False, cited=7)` |
| `ArchGate` 자가 리뷰 | `11` / `37.28s` | 없음 | `src/` `0`건, 잠긴 `tests/integration/*.rs` `cognitive_complexity` `4`건으로 정직 차단 |

---

## 검증 계층 (Tier 0 ~ Tier 4)

파일 길이 하드 상한은 `RG-COH-002`, `pre-edit`, `audit` `file_bloat` 전체에서 **`800`줄 이하**(프로덕션 및 전체 LOC 공통)로 통일되어 있습니다. **`450` 프로덕션 LOC**는 `contract` 안내에 표시되는 권장 모듈화 기준선으로 유지합니다.

| 계층 | 종료 코드 | 규칙 ID | 핵심 검사 범위 |
| :--- | :---: | :--- | :--- |
| **Tier 0** | `10` | `RG-TRUST-001..004` | 신뢰 기판 해시, `Cargo.toml` 린트 잠금, 보호 설정, 기준 `#[test]` 삭제/우회 차단, 단언문 축소 차단, `[tcb]` 외부 `#[allow]`/`#[expect]` 금지 |
| **Tier 1** | `11` | `RG-CLIPPY-001..008` | `CARGO_ENCODED_RUSTFLAGS`로 `-D` 강제 주입(사용자 작성 `#[allow]`/`#[expect]`는 Tier 0 `RG-TRUST-004`로 차단하고 프로크 매크로 내부 속성만 허용): `unwrap_used`/`expect_used`, `panic`/`todo`/`unimplemented`/`unreachable`/`exit`, `indexing_slicing`/`string_slice`, `ptr_arg`, `needless_range_loop`, 과도한 `bool`, 복잡도/줄 수/인자 수, `unused_must_use`/`let_underscore_drop`/`map_err_ignore`/`dbg_macro`/`unsafe_op_in_unsafe_fn` |
| **Tier 2-A** | `12` | `RG-DAG-001..002`, `RG-TCB-001`, `RG-COH-001..005` | 계층 DAG 및 `tarjan_scc` 순환 검출, `unsafe`/FFI/`asm!`/`static mut` TCB 격리(`// SAFETY:` 필수), 금지 모듈명(`utils`/`helpers`/`common`/`types`/`misc`/`manager`/`shared`/`mod`), `800 LOC`/중첩 `<= 4`/Fan-out `<= 12`, 필드 비공개, 열거형 위임, Tramp Data 및 Data Clumps |
| **Tier 2-B** | `12` | `RG-RUST-001..008` | 미선언 매직 리터럴 및 하드코딩 경로/URL, 무의미 상수(`ONE = 1`), 다중 필드 `Deref`/`DerefMut`, Stringly-Typed 분기, `Box::leak`/`mem::forget`, `RefCell` 남용, 거대 `Arc<Mutex<T>>`, 제네릭 단형화 비대화 |
| **Tier 2-C** | `13` / `14` | `RG-HACK-001..005`, `RG-TEST-001..004` | 프로덕션 내부 `#[cfg(test)]`, 테스트 경로 `process::exit(0)`, 테스트 픽스처 과적합 하드코딩, 가짜 스텁, 침묵 `Result::Err` 삼킴, 동어반복 단언, 고립 테스트, `.is_ok()`/`.is_some()` 약한 오라클, 선택적 `cargo-mutants --in-diff` (`exit 14`) |
| **Tier 2-D** | `15` | `RG-MMD-001..006` | Mermaid(`specs/*.mmd`) 2단계 검증: Pre-Lock 구문/매핑/도달성/막다른 상태/간선 상한 검사 및 양방향 `Spec \ Code`, `Code \ Spec` 그래프 차집합 |
| **Tier 3** | `16` | `RG-SLM-001..004` | 선택적 로컬 3B SLM 트리아지(40~80줄 슬라이스, `[STATIC_FACTS]`, 엄격 JSON 스키마, TCB Fail-Closed 에스컬레이션) |
| **Tier 4** | `0` / `16` | 출력 계층 | 1~3줄 인세션 반려(최대 `10`건, 원본 `.rattle-gate/last_fail.log`) 및 자기완결 `FrontierReviewPacket` (`.json` + `.md`, `<= 12,000` 토큰) |

---

## 빠른 시작 및 설치

### 사전 빌드 바이너리 설치 (권장)

Windows(`x86_64`), Linux(`x86_64`), macOS(`aarch64`/`x86_64`)용 바이너리와 `SHA256SUMS.txt`가 [GitHub Releases](https://github.com/codenameis/ArchGate/releases)에 배포됩니다.

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.ps1 | iex

# 보조 도구 6종(just, ast-grep, cargo-nextest, cargo-mutants, cargo-deny, rust-analyzer) 포함 설치
.\scripts\install.ps1 -WithTools
```

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.sh | sh

# 보조 도구 포함 설치
sh scripts/install.sh --with-tools
```

### 소스 빌드 설치 (Rust `>= 1.100.1`, Edition 2024)

```bash
cargo install --locked --git https://github.com/codenameis/ArchGate
# 또는 로컬 체크아웃에서 설치
cargo install --locked --path .
```

### 전역 상시 전수검사 모드 (`ARCHGATE_FULL_SCAN=1`)

`ARCHGATE_FULL_SCAN`에 `1`, `true`, `yes`, `on`, `full`을 설정하면 기본 diff 명령이 자동으로 전체 워크스페이스 검사로 전환됩니다.

| 명령어 | 기본 동작 | `ARCHGATE_FULL_SCAN=1` 적용 시 | 명시적 덮어쓰기 |
| :--- | :--- | :--- | :--- |
| `archgate boundary` | `--diff` | `--full` | `--diff` |
| `archgate fast` | dirty 패키지 | `--workspace` | `-` |
| `archgate verify` | dirty + 역의존 | `--workspace` | `-` |
| `archgate audit` | `--touched-only` | `--full-repo` | `--touched-only` |
| `archgate hook stop` | diff 경계 검사 | 전체 경계 검사 | `-` |

### 기본 실행 흐름

```bash
# 1. 초기 boundaries.toml DAG 추론 및 17종 하네스 템플릿 배포
archgate infer --write
archgate init

# 2. 대상 저장소 무흔적 단독 검사 (내부 .archgate/ 미생성)
archgate scan path/to/repo --clippy on

# 3. 기본 fast / verify 게이트 (통과 시 3바이트 OK\n, verified_receipt.json 갱신)
archgate boundary --full
archgate fast --workspace
archgate verify --workspace

# 4. Rattle-Gate 결정론 검사(Tier 0~2D) 및 선택적 SLM 리뷰(Tier 3~4)
archgate trust-lock
archgate check --full
archgate review --with-local-slm --skip-mutants --emit-packet .rattle-gate
```

---

## 선택적 로컬 SLM 사이드카 (Tier 3)

로컬 SLM 사이드카는 본체와 느슨하게 분리되어 있으며 기본값은 비활성입니다. `--with-local-slm`이나 `--require-slm`을 지정하지 않으면 모델 서버를 기동하지 않으며 HTTP 호출도 발생하지 않습니다.

### 검증된 하드웨어 및 런타임

- **검증 모델:** `Nanbeige4.3-3B-Q4_K_M.gguf` (`2,793,675,360 B`, `2.60 GiB`)
- **런타임:** `llama.cpp` `b13710` (`win-cuda-12.4-x64`, `models/llama-cpp/llama-server.exe`)
- **VRAM 사용량:** `6 GB` RTX 3060 Mobile 환경에서 `-c 8192 -fa on -ctk q8_0 -ctv q8_0 --reasoning-budget 384` 옵션 기준 `1,954 -> 5,181 MiB` (`+3,227 MiB` 증가, 여유 `814 MiB`, 콜드 로드 `2.09s`)
- **무결성 검증:** 자동 기동 전 `slm_sidecar.expected_model_sha256` 또는 `models/SHA256SUMS.txt`의 SHA-256 해시 일치를 검사하며 불일치 시 실행을 거부함
- **루프백 제한:** 클라이언트는 루프백 주소(기본값 `http://127.0.0.1:8091/v1/chat/completions`)만 허용함

### 모델 탐색 순서

ArchGate는 아래 순서로 `llama-cpp/llama-server.exe`와 `Nanbeige4.3-3B-Q4_K_M.gguf`를 탐색합니다.

1. `rattle-gate.toml` 내 `[slm_sidecar].models_dir` (`--root` 기준 상대 경로 또는 절대 경로)
2. `ARCHGATE_MODELS_DIR` 환경변수
3. `<root>/models`
4. `~/.archgate/models` (Windows는 `%USERPROFILE%\.archgate\models`)
5. `archgate` 실행 파일 기준 상위 8단계 디렉터리의 `models`

### 수동 서버 제어 (`models/start-sidecar.ps1`)

반복 리뷰 시 매번 자동 기동 및 종료하는 대신 서버를 백그라운드로 유지할 수 있습니다.

```powershell
powershell -ExecutionPolicy Bypass -File "models\start-sidecar.ps1" -Action background -ContextSize 8192 -ReasoningBudget 384
powershell -ExecutionPolicy Bypass -File "models\start-sidecar.ps1" -Action status
powershell -ExecutionPolicy Bypass -File "models\start-sidecar.ps1" -Action stop
```

지원 동작: `start`(포그라운드), `background`(`/health` 최대 45초 대기), `status`, `stop`.

### 4대 한정 분류 과업 및 Fail-Closed 기준

| 규칙 ID | `task_kind` | 판정 과업 | 기본 출력 상한 | 에스컬레이션 조건 |
| :--- | :--- | :--- | :---: | :--- |
| `RG-SLM-001` | `ERR_SWALLOW_VS_FALLBACK` | 의미론적 에러 삼킴 vs 정당한 기본값 폴백 | `256` | `VIOLATION` 및 `confidence >= 0.78` |
| `RG-SLM-002` | `BORROW_EVASION_CLONE_OR_PARSE_VIOLATION` | 보로우 회피 `.clone()` vs 정당한 복제 | `256` | `VIOLATION` 및 `confidence >= 0.78` |
| `RG-SLM-003` | `SEMANTIC_HOLLOW_STUB` | Def-Use를 우회한 껍데기 스텁 여부 | `256` | `VIOLATION` 및 `confidence >= 0.78` |
| `RG-SLM-004` | `UNSAFE_SAFETY_COMMENT_ALIGNMENT` | `// SAFETY:` 사전조건과 직전 가드 부합 여부 | `768` (`tcb_enable_thinking = true`, `--reasoning-budget 384`) | Fail-Closed: `verdict != BENIGN` 또는 `confidence < 0.85` |

샘플링은 `temperature = 0.0`, `top_p = 1.0`, `repeat_penalty = 1.05`, `seed = 42`로 고정되며 엄격 JSON 스키마 출력을 강제합니다. `RG-SLM-004` 루브릭은 오버플로 안전 경계(`checked_add`/`checked_sub`)를 요구하고, 랩어라운드 `idx + N` 및 불안전 `saturating_sub`를 명시 거부하며, `idx < slice.len()`은 1-원소 타입 지정 `&[T]` 접근으로 한정하고 앵커링 없는 보정 신뢰도 보고를 지시합니다. 비-TCB 과업에서 모호(`UNCERTAIN` 또는 저신뢰)로 판정된 항목은 오탐 비용 역전을 막기 위해 `.rattle-gate/slm_audit.jsonl`에만 기록합니다.

전 과업 Thinking 모드(`B_fixed`, 원시 정확도 `93.3%` / Fail-Closed 에스컬레이션 정확도 `96.7%`)는 `rattle-gate.toml`에서 선택적으로 활성화할 수 있습니다(`loader.rs`가 `reasoning_budget` `-1..=65536`, 완료 상한 `>= 1`, 추론 활성 시 `reasoning_budget < completion_cap` 교차 검증 수행):

```toml
[slm_sidecar]
enable_thinking = true
reasoning_budget = 384
max_completion_tokens = 768
tcb_max_completion_tokens = 768
timeout_ms = 30000
tcb_timeout_ms = 30000
```

---

## 설정 파일 체계

ArchGate는 워크플로에 따라 3종 설정 파일을 사용합니다.

1. **`rattle-gate.toml`** (Tier 0~4 정책, `deny_unknown_fields` 엄격 검증, 전체 스키마는 [SPEC.md](SPEC.md) 10.1절 참조):
   - 주요 섹션: `[workspace]`, `[trust_boundary]`, `[clippy_force]`, `[[layers]]`, `[tcb]`, `[cohesion]`, `[rust_antipatterns]`, `[reward_hacking]`, `[mutation]`, `[[mutant_exceptions]]`, `[mermaid]`, `[slm_sidecar]`, `[frontier_packet]`
   - 주요 코드 기본값(`src/policy/rattle_config/defaults.rs`): `max_prod_loc = 800`, `max_total_loc = 800`, `cognitive_complexity_max = 15`, `fn_lines_max = 80`, `fn_args_max = 5`(단, 저장소 `clippy.toml` 및 `templates/clippy.toml`은 `too-many-arguments-threshold = 6`), `context_size = 8192`, `max_input_tokens = 6144`, `reasoning_budget = 384`, `tcb_timeout_ms = 30000`, `max_completion_tokens = 256`, `tcb_max_completion_tokens = 768`, `max_packet_tokens = 12000`
   - `rattle-gate.toml`이 없으면 `boundaries.toml`을 자동 어댑트하여 동작함
2. **`boundaries.toml`** (Zone DAG 및 거버넌스 계약, [boundaries.toml](boundaries.toml) 참조):
   - `[[zones]]`: `allow_depends_on`, `allow_intra_zone`, `allow_unsafe`, `frozen = true`(`pre-edit` 및 `boundary`에서 `ARCH-FROZEN-001` 차단)
   - `rationale`, `forbid_reasons`, 최상위 `[[decisions]]`: 진단 메시지 및 `contract`/`map` 출력에 `[why: ...]` 근거 부착
   - `[[waivers]]`: 범위 글롭(`scope`), 사유(`reason`), 선택적 UTC 만료일(`expires = "YYYY-MM-DD"`, 만료 시 `WAIVER-EXPIRED`) 선언 및 `vet` 추적
3. **`.agents/.state/scope_contract.json`** (커밋당 Write-Once 산탄총 수술 방지 계약):
   - 현재 `head_oid`와 정확히 일치해야 하며 와일드카드(`*`) 없는 구체 경로 `allowed_files` 목록만 허용함
   - 5개 초과 파일 수정 시 계약에 없는 파일 편집을 차단함

---

## CLI 서브커맨드 및 종료 코드

### 전역 옵션

- `--root <DIR>`: 대상 워크스페이스 루트 (기본값: `.`)
- `--config <FILE>`: 명시적 `boundaries.toml` 또는 `rattle-gate.toml` 경로 (미존재 시 Fail-Closed)
- `--baseline <FILE>`: 외부 베이스라인 JSON 경로
- `--offline`: Cargo 도구에 `--offline --locked`, `rust-analyzer`에 `CARGO_NET_OFFLINE=true` 전달
- `--stateless`: 디스크 AST 캐시와 `.archgate/` 로그 및 영수증 쓰기 비활성화

### 서브커맨드 전체 목록 (17개)

| 서브커맨드 | 역할 | 주요 플래그 |
| :--- | :--- | :--- |
| `scan` | 무흔적 단독 `boundary` + `audit` 검사 | `[PATH]`, `--diff`, `--no-cache`, `--format`, `--checks`, `--scip`, `--git`, `--clippy` |
| `infer` | Cargo/`use` 그래프로 계층형 Zone DAG 추론 | `--write`, `--force`, `--by <auto\|crate\|module>`, `--git` |
| `vet` | `boundaries.toml`과 코드/이력 드리프트 점검 | `--format`, `--window-days`, `--git` |
| `contract` | 파일별 Zone 규칙, 결정사항, LOC 상한, 심볼, 공변경 조회 | `<FILE>`, `--format`, `--window-days`, `--git` |
| `map` | 워크스페이스 Zone 토폴로지 및 미소속 단위 출력 | `--format <text\|mermaid\|json>`, `--git` |
| `hook` | 고속 에이전트 훅 게이트 | `<pre-edit\|pre-cmd\|post-audit\|session-start\|stop>`, `--block-exit-code`, `--input` |
| `init` | 내장 하네스 템플릿 17종 배포 및 드리프트 점검 | `--check`, `--dry-run`, `--force`, `--infer`, `--toolchain` |
| `boundary` | Zone DAG, SCC 순환, DDD, unsafe, frozen, 잠금 검사 | `--diff` \| `--full`, `--max-issues`, `--scope`, `--lock-config`, `--unlock-config`, `--snapshot-update`, `--write-baseline`, `--ignore-baseline`, `--strict-tools`, `--git` |
| `fast` | `boundary`, `fmt --check`, `clippy` JSON, `ast-grep` | `--workspace`, `--max-issues`, `--strict-tools`, `--git` |
| `verify` | `fast`, 테스트, `--doc`, `cargo doc`, 영수증 갱신 | `--workspace`, `--max-fail-lines`, `--max-assert-chars`, `--max-issues`, `--strict-tools`, `--git` |
| `mutants` | `cargo mutants --in-diff` 및 `MUT-001..003` 판정 | `--mutants-jobs`, `--mutants-timeout`, `--max-mutants`, `--strict-verify`, `--strict-tools`, `--git` |
| `audit` | 응집도, 산탄총 수술, 위생, 시그널, 선택적 Rattle 리뷰 | `--touched-only` \| `--full-repo`, `--top`, `--max-hygiene`, `--window-days`, `--scip`, `--write-baseline` \| `--diff-baseline`, `--unlock-config`, `--strict-tools`, `--format`, `--rattle`, `--with-local-slm`, `--require-slm`, `--fail-on-escalation`, `--emit-packet`, `--base-ref` |
| `deny` | `cargo deny check` 압축 실행 | `--strict-tools` |
| `check` | Tier 0 ~ Tier 2-D Rattle-Gate 결정론 검사 | `--diff` \| `--staged` \| `--full`, `--fast-ast-only`, `--hook-exit-code` |
| `spec-lock` | Mermaid 명세(`specs/*.mmd`) 검증 및 해시 잠금 | `[SPECS...]` |
| `trust-lock` | 보호 파일 해시 및 기준 테스트 잠금 봉인 | `--approve-test-removal <FILE::FN>` |
| `review` | Tier 0 ~ Tier 4 전체 파이프라인 및 선택적 로컬 SLM 리뷰 | `--with-local-slm`, `--require-slm`, `--no-autostart-slm`, `--fail-on-escalation`, `--skip-mutants`, `--emit-packet <DIR>`, `--base-ref <REV>`, `--format <compact\|json\|markdown>` |

### 종료 코드

**Rattle 명령 (`check`, `spec-lock`, `trust-lock`, `review`, `audit --rattle`):**

| 코드 | 열거형 이름 | 의미 |
| :---: | :--- | :--- |
| `0` | `Pass` | 실행한 모든 게이트 통과 |
| `2` | `HookBlock` | 훅 모드 덮어쓰기 차단 코드 (`--hook-exit-code`) |
| `10` | `TrustViolation` | Tier 0 신뢰 경계, 테스트 잠금, 린트 우회 위반 |
| `11` | `ClippyForbid` | Tier 1 강제 Clippy 또는 rustc 위반 |
| `12` | `ArchOrAntipattern` | Tier 2-A/2-B DAG, TCB, 응집도, Rust 안티패턴 위반 |
| `13` | `HackOrWeakTest` | Tier 2-C 보상 해킹 트랩 또는 약한/고립 테스트 |
| `14` | `MutationFailure` | Tier 2-C 변이 테스트 실패 (`cargo-mutants`) |
| `15` | `MermaidMismatch` | Tier 2-D Mermaid Pre-Lock 또는 Graph Diff 불일치 |
| `16` | `SlmEscalation` | `--fail-on-escalation` 조건 하 Tier 3 SLM 에스컬레이션 |
| `64` | `ConfigOrCliError` | 설정 스키마 또는 CLI 인자 오류 |
| `65` | `ToolMissing` | 필수 외부 바이너리 미설치 |
| `66` | `SlmUnreachable` | 필수 로컬 SLM 서버 접속 실패 또는 SHA-256 검증 실패 |

**기본 하네스 게이트 (`scan`, `infer`, `vet`, `contract`, `map`, `init`, `boundary`, `fast`, `verify`, `mutants`, `audit`, `deny`, `hook`):**

| 코드 | 의미 |
| :---: | :--- |
| `0` | 게이트 통과, 또는 유효한 3/3 `ESCALATION.json` 조건 충족에 따른 `hook stop` 승인 |
| `1` | 아키텍처, 린트, 테스트, 설정, 드리프트, 권한 없는 플래그 위반 |
| `2` | 훅 차단(`pre-edit`, `pre-cmd`, `stop`) 또는 변이 테스트 실패(`MUT-001` / `MUT-002`) |

---

## 자체 5-Zone 아키텍처, 보안, 위협 모델 및 라이선스

### 자체 적용 5-Zone DAG

ArchGate는 `Cargo.toml`의 `[lints.rust] unsafe_code = "deny"` 설정(`#![forbid(unsafe_code)]` 아님), Edition 2024 부모-자식 서브모듈, `mod.rs` 및 수평 유틸리티 파일 0건, 전 `src/*.rs` `800`줄 이하(최대 파일: `src/boundary.rs` `705`줄) 불변식을 스스로 강제합니다.

| Zone | 소속 모듈 | 허용 의존성 | Zone 내부 참조 |
| :--- | :--- | :--- | :---: |
| `L0_core` | `policy`, `workspace` | 없음 | 허용 |
| `L1_syntax_vcs` | `vcs`, `graph` | `L0_core` | 금지 |
| `L2_engines` | `guard`, `boundary`, `compressor`, `scip`, `git_history`, `scaffold` | `L0_core`, `L1_syntax_vcs` | 금지 |
| `L3a_analysis` | `cohesion`, `audit` | `L0_core` ~ `L2_engines` | `audit -> cohesion` |
| `L3b_shell` | `cli`, `main` | `L0_core` ~ `L3a_analysis` | 허용 |

### 보안 통제 장치

- **에이전트 잠금 모드 (`ARCHGATE_AGENT=1`):** 테스트 및 설정 잠금을 강제하며 `--unlock-config`, `--snapshot-update`, `--write-baseline`, `init --force`를 거부함
- **정규화 Path Jail:** 아직 생성되지 않은 대상 파일도 디스크 상 가장 깊은 조상 디렉터리를 정규화해 `..` 탈출, 심볼릭 링크, Windows NTFS 정션 우회를 차단함
- **무프로세스 명령 방화벽:** 따옴표 구간, 파이프 셸, `eval`, 명령 치환, 컴파일러 우회 환경변수(`RUSTFLAGS`, `RUSTC_WRAPPER`), 리다이렉션, 최대 4단계 중첩 `-c`/`-e`를 검사함
- **3/3 Stop 서킷브레이커:** `.archgate/verified_receipt.json`이 현재 `HEAD` 및 `tree_sha256`와 일치할 때까지 종료를 차단하며, 3회 연속 실패 후 유효한 `.agents/.state/ESCALATION.json`만 예외 승인함
- **무오염 Git diff:** 임시 `GIT_INDEX_FILE` 복사본을 사용해 `.git/index` SHA-256을 변경하지 않음

### 위협 모델 및 명시적 비목표

아래 영역은 결정론적 정적 게이트와 로컬 3B SLM의 판정 범위 밖으로 명시하며, `FrontierReviewPacket` 기반 프런티어 LLM 1회 리뷰 또는 인간 코드오너 승인 영역으로 이관합니다.

| 비목표 / 한계 항목 | 미검출 사유 | 책임 주체 |
| :--- | :--- | :--- |
| 비즈니스 도메인 수식 및 기획 의도 정답성 | 잘못된 세율/할인 계수와 같은 오해를 담은 테스트는 AST 및 변이 검사를 모두 통과함 | 프런티어 LLM 리뷰 및 인간 도메인 오너 |
| 일반 루프 종료성 및 분산 Liveness | 유한 `specs/*.mmd` 외부의 입력 의존 정지성 및 합의 진행성은 결정 불가능함 | 프런티어 리뷰 / Kani 또는 TLA+ |
| 외부 C/C++/GPU 바이너리 및 DB 런타임 드리프트 | Rust 소스 바깥의 링크 바이너리 메모리 오염 및 실제 DB 스키마 상태는 정적 관측 불가 | 런타임 통합 테스트 및 새니타이저(ASan/MSan) |
| 초기 신뢰 기판 오염 | `trust-lock` 이전 이미 약화된 테스트 또는 잘못 승인된 `[[mutant_exceptions]]` | 인간 CODEOWNERS 감사 |

### 기여 안내 및 라이선스

상세 규칙과 스키마는 [SPEC.md](SPEC.md), 기여 절차는 [CONTRIBUTING.md](CONTRIBUTING.md), 변경 내역은 [CHANGELOG.md](CHANGELOG.md), 보안 취약점 비공개 제보는 [SECURITY.md](SECURITY.md)를 참고해 주시기 바랍니다.

[Apache License, Version 2.0](LICENSE-APACHE) 또는 [MIT License](LICENSE-MIT) 중 선택하여 사용할 수 있는 듀얼 라이선스입니다.
