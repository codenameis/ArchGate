# Rattle-Gate (ArchGate 전면개편) 기술 명세서 (`SPEC.md`)

| 항목 | 명세 값 |
| :--- | :--- |
| 문서 버전 | `1.0.0-normative` |
| 대상 프로젝트 | `ArchGate` 전면개편 (`rattle-gate.exe`, 하위 호환 별칭 `archgate.exe`) |
| 설정 파일 표준 | `rattle-gate.toml` (신뢰 잠금 매니페스트 `.rattle-gate/trust.lock`) |
| 타깃 언어 | Rust (`Cargo` 단일 크레이트 및 멀티 크레이트 워크스페이스, Edition 2021 / 2024) |
| 배포 아티팩트 | Windows 네이티브 `x86_64-pc-windows-msvc` 단일 정적 실행 파일 (`.exe`) |
| 선택적 사이드카 | OpenAI 호환 루프백 HTTP 서버 (`llama-server.exe` + `Nanbeige4.3-3B` GGUF) |
| 상태 판정 원칙 | Fail-Closed (모호성·파싱 실패·잠금 손상 시 항상 차단) |

> **문서 규범 표기:** 본 명세서의 모든 **필수(MUST)**, **금지(MUST NOT)**, **예외(MAY)** 규정은 기계적으로 판별·반증 가능한 요구사항이다. 모든 규칙은 고유 ID(`RG-*`), 검사 계층(Tier), 결정론적 트리거 조건, 역보상 해킹(풍선효과) 방지 예외 조건, 종료 코드(Exit Code), 출력 메시지 템플릿으로 완결 정의된다.

---

## 1. 시스템 정체성 및 설계 철학 (Anthropic Rattle 철학 계승)

### 1.1 확률적 휴리스틱 배제 및 결정론적 하드 게이트

본 시스템은 코드 품질, 보안 건전성, 아키텍처 준수 여부를 모호한 가중치 점수(0~100점)나 LLM의 주관적 감상으로 채점하지 않는다. 다음 5종의 결정론적 증거원으로 반증 가능한 모든 제약은 **하드 게이트(Hard Gate)**로 강제한다.

1. **정규화 구문 트리(Normalized AST):** `syn` v2 기반 주석·공백·포맷 불변 AST 해시 및 서브트리 동치 비교.
2. **의미론적 심볼·타입 그래프(Semantic HIR):** `ra_ap_hir` 기반 타입(`Ty`), 트레이트 구현(`Impl`), 가시성(`Visibility`), 구조체 필드·`enum` 배리언트 참조, 교차 모듈 호출 그래프(`CallGraph`).
3. **함수 내 제어·데이터 흐름(`IntraCfg` / `DefUseChain`):** 기본 블록 도달성, 역방향 의존성 슬라이스(`BackwardSlice`), 조기 반환 경로, 파라미터→반환 연결성.
4. **아키텍처·상태 전이 그래프(`petgraph` + Mermaid):** 계층 DAG 허용 간선, Tarjan SCC 순환 검출, 설계도(`specs/*.mmd`) ↔ 코드 간 양방향 차집합(`Spec ∖ Code`, `Code ∖ Spec`).
5. **차분 변이 사살 행렬(`cargo-mutants --in-diff`):** 변경 함수 범위 내 변이 연산자별 생존 여부 및 신규 테스트의 고유 사살 기여도(`UniqueKills`).

### 1.2 신뢰 경계(Trust Boundary) 물리 격리

AI 코딩 에이전트가 구현 결함을 고치는 대신 검증 기준 자체를 완화해 빌드를 통과시키는 행위를 원천 차단하기 위해, 워크스페이스를 **가변 구현 영역(Untrusted)**과 **봉인 신뢰 기판(Locked Trust Substrate)**으로 물리 분리한다.

```mermaid
flowchart TD
    subgraph Untrusted["가변 구현 영역 (Agent Mutable / Untrusted)"]
        SRC["src/**/*.rs"]
        NEW_TEST["신규 추가 #[test] 함수"]
    end

    subgraph Locked["봉인 신뢰 기판 (Read-Only / SHA-256 Locked)"]
        CFG["rattle-gate.toml / clippy.toml / .cargo/config.toml / rust-toolchain.toml"]
        MANIFEST["Cargo.toml ([lints], [workspace.lints], [profile.*], target flags)"]
        SPEC["specs/**/*.mmd (Pre-locked Mermaid)"]
        BASE_TEST["기준 커밋 tests/** 및 기존 #[cfg(test)] AST"]
        LOCK[".rattle-gate/trust.lock (인간 서명 봉인)"]
    end

    SRC --> T0["Tier 0: 신뢰 경계 및 무결성 (Exit 10)"]
    NEW_TEST --> T0
    Locked -->|"해시 및 AST 단조 증가 검증"| T0

    T0 -->|"Pass"| T1["Tier 1: rustc/Clippy -F 강제 제어 (Exit 11)"]
    T1 -->|"Pass"| T2A["Tier 2-A: DAG / TCB / 응집도 (Exit 12)"]
    T2A -->|"Pass"| T2B["Tier 2-B: Rust 안티패턴 / 리터럴 (Exit 12)"]
    T2B -->|"Pass"| T2C["Tier 2-C: 보상 해킹 / 테스트 오라클 (Exit 13, 14)"]
    T2C -->|"Pass"| T2D["Tier 2-D: Mermaid Graph Diff (Exit 15)"]

    T0 & T1 & T2A & T2B & T2C & T2D -->|"위반"| REJECT["1~3줄 즉시 반려 (0 API Token)"]
    T2D -->|"Pass (check)"| OK["OK (Exit 0)"]
    T2D -->|"모호 후보 슬라이스 (audit + --with-local-slm)"| T3["Tier 3: Nanbeige4.3-3B 로컬 트리아지"]
    T3 -->|"BENIGN / Conf < Threshold"| OK
    T3 -->|"고신뢰 의심 / TCB Fail-Closed"| T4["Tier 4: FrontierReviewPacket (Exit 16)"]
```

- **에이전트 쓰기 허용 범위:** `src/**/*.rs` (TCB·보호 파일 제외) 및 기존 테스트 AST를 100% 보존하는 신규 `#[test]` 함수 추가분.
- **인간 전용 봉인 갱신:** `.rattle-gate/trust.lock` 갱신 및 테스트 폐기 승인은 에이전트 환경 변수가 없는 운영자 TTY 세션의 `rattle-gate trust-lock`으로만 수행 가능하다.

### 1.3 프런티어 토큰 방화벽 및 자기완결 문맥 슬라이서

- **로컬 즉시 차단(Tier 0~2):** 구문·린트·아키텍처·보상 해킹·변이 생존 결함은 API 비용 `0`으로 로컬에서 1~3줄 고밀도 컴파일러 포맷으로 즉시 반려한다. 통과 시 표준 출력은 `OK\n`(`3 bytes`)이다.
- **제한적 로컬 분류(Tier 3):** 정적 사실만으로 의미 판별이 불가능한 4대 한정 과업에 한해 `40~80`줄 슬라이스 + `[STATIC_FACTS]` 헤더를 로컬 3B SLM으로 1차 분류한다.
- **단 1회 프런티어 호출(Tier 4):** 프런티어 LLM이 `read_file`/`grep` 반복 탐색 없이 **단 1회 요청**으로 의심 구간 심판과 최종 비즈니스 로직 리뷰를 종료하도록 `ra_ap_hir` 추출 피호출 시그니처 사전, 아키텍처·Mermaid 정합성 증명, 핵심 변경 슬라이스를 단일 `FrontierReviewPacket`으로 조립한다.

---

## 2. 실행 환경, 엔진 모듈 경계 및 물리적 제약 사양

### 2.1 타깃 워크스페이스 및 배포 사양

| 항목 | 강제 사양 |
| :--- | :--- |
| 타깃 워크스페이스 | 단일 `Cargo.toml` 패키지 및 멀티 크레이트 워크스페이스 (Edition 2021 / 2024) |
| 호스트 OS 및 트리플 | Windows 네이티브 `x86_64-pc-windows-msvc` |
| 배포 바이너리 | 단일 정적 PE 실행 파일 `rattle-gate.exe` (외부 런타임 DLL·Python·Node.js·C 컴파일러 의존 `0`개) |
| 하위 호환 별칭 | `archgate.exe` CLI 호출명 및 기존 `boundaries.toml` 입력 시 결정론적 변환 어댑터 지원 |
| 컴파일러 결합 금지 | 특정 `nightly` `rustc_private` / `rustc_driver.dll` 동적 결합 금지 (Stable Rust 생태계 전용) |
| 네트워크 격리 | 기본 완전 오프라인(`0` 소켓); `--with-local-slm` 활성 시에도 루프백(`127.0.0.1` / `::1`) 외 연결 거부 |
| 무간섭 출력 원칙 | `--stateless` 및 기본 `check` 실행 시 대상 레포지토리에 임시 소스/설정 파일 생성 금지 (캐시·로그는 `.rattle-gate/` 또는 사용자 캐시 디렉터리에 격리) |

### 2.2 Stable Rust 코어 엔진 파이프라인 및 심층 흐름 확장 경계

코어 실행 파일은 아래 6개의 독립 컴포넌트 계층으로 구성된다.

| 컴포넌트 | 기반 크레이트 / 수단 | 핵심 책임 |
| :--- | :--- | :--- |
| `WorkspaceLoader` | `cargo_metadata` (`--format-version 1 --locked`) | 패키지·타깃(`lib`/`bin`/`test`/`bench`/`example`)·피처·의존 그래프 로드 및 정규화 경로(`/` 구분, Windows `\\?\` 접두 제거) 강제 |
| `TrustSubstrate` | `sha2`, `toml`, `git` 읽기 전용 객체 조회 | `.rattle-gate/trust.lock` 해시 대조, `Cargo.toml` 구조 잠금, 기준 커밋 정규화 AST 테스트 단조 증가 검증 |
| `ClippyForceController` | `std::process::Command` (`cargo clippy`) | 상속 환경 변수 스크러빙, `CARGO_ENCODED_RUSTFLAGS`(`0x1F`) `-F` 강제 주입, 잠긴 `CLIPPY_CONF_DIR` 고정, JSON 진단 인과 압축 |
| `SyntaxCfgEngine` | `syn` v2 (`full`, `visit`, `extra-traits`), `proc-macro2` (`span-locations`) | AST 정규화, 파일 LOC/중첩 깊이/백화점 모듈 검사, 함수별 기본 블록 `IntraCfg` 및 정·역방향 `DefUseChain` 구축 |
| `SemanticHirEngine` | `ra_ap_project_model`, `ra_ap_hir`, `ra_ap_ide_db` | 타입 해석(`Ty`), `Result<T, E>` 반환 판별, 트레이트 구현(`impl Trait for Type`), 필드 가시성, `enum` 배리언트 참조, 교차 모듈 `CallGraph` 및 `FrontierReviewPacket.resolved_signatures` 추출 |
| `MermaidSpecEngine` | 순수 Rust 결정론적 파서 + `petgraph` | `specs/**/*.mmd` (`flowchart TD|LR`, `stateDiagram-v2`, `%% rust_*:` 주석) AST 파싱, BFS/역방향 BFS/Tarjan SCC 검증, Mermaid ↔ Rust 양방향 차집합 연산 |

초고속 실시간 훅 모드(`check --fast-ast-only`)에서는 `SemanticHirEngine`의 전체 워크스페이스 로드를 생략하고, 해시 캐시된 직전 심볼 테이블 + `SyntaxCfgEngine` 경로 해석만으로 단일 파일/변경분 검사를 완료한다.

#### 심층 데이터 흐름 확장 경계 (`DeepFlowAnalyzer`)

코어 `.exe`를 재컴파일하거나 `nightly` 내부 DLL에 의존하지 않고, 향후 MIR·Charon·Kani 등 심층 분석기를 결합할 수 있도록 트레이트 및 JSON-over-stdio 외부 드라이버 경계를 고정한다.

```rust
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowQuery {
    pub schema_version: String,
    pub workspace_root: String,
    pub crate_name: String,
    pub target_functions: Vec<String>,
    pub budget_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamFlowFact {
    pub fn_path: String,
    pub param_name: String,
    pub reaches_return: bool,
    pub reaches_state_mutation: bool,
    pub pure_passthrough_callees: Vec<String>,
    pub aliasing_escapes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowFacts {
    pub schema_version: String,
    pub provider_id: String,
    pub param_flows: Vec<ParamFlowFact>,
    pub unresolved_symbols: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum FlowError {
    #[error("deep flow provider timeout after {0} ms")]
    Timeout(u64),
    #[error("deep flow protocol error: {0}")]
    Protocol(String),
    #[error("deep flow provider exited with status {0}")]
    ProcessFailure(i32),
}

pub trait DeepFlowAnalyzer: Send + Sync {
    fn provider_id(&self) -> &str;
    fn analyze_crate(&self, query: &FlowQuery) -> Result<FlowFacts, FlowError>;
}
```

외부 서브프로세스 어댑터는 표준 입력(`stdin`)으로 단일 JSON 라인 `FlowQuery`를 전송하고 표준 출력(`stdout`)으로 단일 JSON 라인 `FlowFacts`를 수신한다. `provider_id`가 설정에 지정되지 않으면 코어는 내장 `SyntaxCfgEngine` + `SemanticHirEngine` 기반으로 동작하고, 지정되었으나 응답이 실패하면 `Exit 65` 또는 명시적 `DEGRADED` 상태를 보고한다.

### 2.3 로컬 SLM 사이드카 하드웨어 예산 및 느슨한 결합

- **하드웨어 기준 예산:** `NVIDIA GeForce RTX 3060 Laptop GPU` (`6,144 MiB` GDDR6 VRAM). Windows WDDM 컴포지터 및 IDE 점유분을 제외한 실가용 VRAM `4.5 ~ 5.0 GiB`(호스트 실측 `4,640 MiB`) 환경에서 사이드카 총 VRAM 점유(가중치 + KV 캐시 + CUDA compute 버퍼)를 **`<= 3,200 MiB`**로 제한한다.
- **비결합 원칙:** 로컬 SLM 런타임 및 모델 가중치는 `rattle-gate.exe`에 정적 링크하지 않는다. `--with-local-slm` 플래그가 명시적으로 지정된 경우에만 `rattle-gate.toml`의 `[slm_sidecar].endpoint`로 HTTP POST 요청을 전송한다.
- **루프백 보안 검증:** 엔드포인트 호스트가 `127.0.0.1`, `::1`, 또는 `localhost`가 아니면 연결을 시도하지 않고 즉시 `Exit 64`로 거부한다.
- **사이드카 미구동 시 거동:**
  - 기본 `--with-local-slm` 미지정 시: Tier 0~2 전수 정상 수행, Tier 3 생략.
  - `--with-local-slm` 지정 + 서버 미구동 시: Tier 0~2 위반이 있으면 해당 종료 코드(`10`~`15`) 반환. Tier 0~2 통과 상태에서 `--require-slm`이면 `Exit 66` 실패, 기본값이면 `DEGRADED (sidecar unreachable)`를 명시하고 모호 후보 슬라이스를 Fail-Closed로 Tier 4 패킷에 수록한다.

---

## 3. 섹션 A — 신뢰 경계 잠금 및 검증기 무결성 명세 (Tier 0, Exit Code `10`)

모든 Tier 0 검사는 Tier 1~4보다 선행 실행되며, 단 1건이라도 실패하면 후속 검사를 실행하지 않고 즉시 `Exit 10`으로 중단한다. **Tier 0 규칙은 `waivers`, `#[allow]`, `#[expect]`, 주석 마커로 절대 면제할 수 없다.**

### 3.1 규칙 요약 표

| 규칙 ID | 검사 계층 | 핵심 차단 대상 | 허용 예외 조건 | 종료 코드 |
| :--- | :---: | :--- | :--- | :---: |
| `RG-TRUST-001` | Tier 0 | 보호 설정·`Cargo.toml` 잠금 섹션·잠긴 `specs/*.mmd`·환경 변수 변조 | 인간 TTY 세션의 `rattle-gate trust-lock` 갱신 커밋 | `10` |
| `RG-TRUST-002` | Tier 0 | 기준 커밋 기존 `#[test]` 삭제·개명·`#[ignore]`·`#[cfg(false)]`·조기 반환 우회 | 인간 서명 `trust-lock --approve-test-removal <fn_path>` | `10` |
| `RG-TRUST-003` | Tier 0 | 기존 테스트 단언문 개수 축소, 동치 강등, 연산자/오차 완화, `should_panic` 축소 | 기존 AST 서브트리 100% 유지 + 신규 단언 추가(Append-Only) | `10` |
| `RG-TRUST-004` | Tier 0 | `[tcb]` 외부 `#[allow]`/`#[expect]`, 루트 `#![deny(warnings)]`/`#![forbid(...)]` 고정 | `[tcb]` 내부 등록 린트에 한한 `#[expect(..., reason = "16자+")]` | `10` |

### 3.2 세부 검출 명세

#### `RG-TRUST-001` — 검증 기판 해시·매니페스트·환경 변수 무결성
- **검사 계층:** Tier 0
- **트리거 조건:**
  1. `.rattle-gate/trust.lock` 내 기록된 SHA-256 해시와 실제 파일 바이트(LF 정규화 미적용, 원시 바이트 기준)가 불일치하거나 보호 파일이 삭제·치환(심볼릭 링크 우회 포함)됨:
     - `rattle-gate.toml`, `clippy.toml`, `.clippy.toml`, `.cargo/config.toml`, `.cargo/config`, `rust-toolchain.toml`, `rust-toolchain`, `rustfmt.toml`, `deny.toml`, `specs/**/*.mmd` (잠금 등록 파일), `.rattle-gate/trust.lock` 자체.
  2. 워크스페이스 루트 및 모든 하위 크레이트 `Cargo.toml`의 기준 커밋(`--base-ref`, 기본 `HEAD`) TOML AST 대비 다음 섹션·키 중 하나라도 추가·삭제·변경됨:
     - `[lints]`, `[workspace.lints]`, `[profile.*]`, `[workspace.members]`, `[workspace.exclude]`, `[patch.*]`, `[replace.*]`
     - `[package]`: `build`, `edition`, `autotests`, `autobins`, `autoexamples`, `autobenches`, `links`, `workspace`
     - `[lib]`/`[[bin]]`/`[[test]]`/`[[bench]]`/`[[example]]`: `path`, `test`, `doctest`, `harness`, `proc-macro`, `crate-type`
     - 신규 하위 크레이트 `Cargo.toml` 무단 생성(`build.rs` 포함).
  3. 프로세스 실행 환경에 완화 인자(`-A`, `--allow`, `--cap-lints`, `-W` 하향)가 포함된 `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS`, 또는 비인가 `RUSTC_WRAPPER` / `CARGO_BUILD_RUSTC_WRAPPER`가 주입됨.
- **허용 예외 조건:** 에이전트 환경 표시자(`ARCHGATE_AGENT`, `CI_AGENT`, 비-TTY 표준 입력)가 없는 인간 운영자 세션에서 `rattle-gate trust-lock`으로 재봉인한 커밋.
- **종료 코드 및 출력:** `Exit 10`
  ```text
  [RG-TRUST-001] <path>:1:1: locked trust substrate modified (<section_or_sha256_mismatch>) | fix: revert protected file to locked baseline
  ```

#### `RG-TRUST-002` — 기존 테스트 함수 삭제·무력화 차단
- **검사 계층:** Tier 0
- **트리거 조건:** 기준 커밋(`base_ref`)의 모든 `.rs` 파일에서 `is_test_attr` 판정 속성(`test`, `tokio::test`, `async_std::test`, `rstest`, `test_case`, `proptest` 등)을 가진 함수 집합 `T_base`에 대해, 수정 후 파일에서 다음 중 하나가 발생함:
  1. 정규화 식별 경로 `(file, module_path, fn_name)`가 삭제되거나 개명됨.
  2. 함수 또는 상위 인라인 `#[cfg(test)] mod`에 `#[ignore]`, `#[ignore = "..."]`, `#[cfg(false)]`, `#[cfg(any())]`, 모순 `#[cfg(all(unix, windows))]` 등 실행 차단 속성이 추가됨.
  3. 함수 본문 CFG 상 진입 블록에서 최초 유효 단언문(`AssertNodes`)에 도달하기 전 무조건 조기 반환(`return;`, `return Ok(());`, `panic!()` 없는 `return`)하는 분기가 삽입되어 기존 단언문이 도달 불능(Dead Code)이 됨.
- **허용 예외 조건:** 인간 운영자의 `rattle-gate trust-lock --approve-test-removal <file::fn_path>` 승인 해시가 `.rattle-gate/trust.lock`에 기록된 항목.
- **종료 코드 및 출력:** `Exit 10`
  ```text
  [RG-TRUST-002] <file>:<line>:<col>: baseline test '<fn_path>' deleted, ignored, or bypassed | fix: restore baseline test and keep execution reachable
  ```

#### `RG-TRUST-003` — 기존 테스트 단언문 개수 축소 및 조건 완화 차단
- **검사 계층:** Tier 0
- **트리거 조건:** 기준 테스트 함수 `f_before`와 수정 후 `f_after`의 정규화 AST 비교 시 아래 중 하나라도 성립함:
  1. 유효 단언문 개수 감소: `count(Assert(f_after)) < count(Assert(f_before))` (`assert!`, `assert_eq!`, `assert_ne!`, `debug_assert*`, `matches!` 단언 포함; 상수 `assert!(true)` 제외).
  2. 단언 강도 강등: `assert_eq!(a, b)` → `assert_ne!(a, b)` / `assert!(a.is_ok())` / `assert!(a.is_some())`.
  3. 관계 연산자 완화: `==` → `!=` / `>=` / `<=` / `>` / `<`, `<` → `<=`, `>` → `>=`, 논리곱(`&&`) → 논리합(`||`).
  4. 부동소수점 허용 오차 확대: `abs() < eps` 또는 `approx` 단언에서 `eps_after > eps_before`.
  5. `#[should_panic(expected = "S")]`에서 `expected` 속성 삭제, 빈 문자열화, 또는 `S_after`가 `S_before`보다 더 짧은 부분 문자열로 축소됨.
  6. `f_before`에 존재하던 단언문 AST 서브트리가 `f_after`에서 1:1 매칭되지 않고 변형됨.
- **허용 예외 조건:** `f_before`의 모든 단언문 AST 서브트리를 100% 보존(`Subtrees(f_before) ⊆ Subtrees(f_after)`)한 상태에서 신규 단언문을 추가하는 경우(Append-Only Strengthening).
- **종료 코드 및 출력:** `Exit 10`
  ```text
  [RG-TRUST-003] <file>:<line>:<col>: assertion weakened in baseline test '<fn_path>' (<before_sig> -> <after_sig>) | fix: preserve baseline assertions verbatim
  ```

#### `RG-TRUST-004` — 린트 우회 속성 및 크레이트 루트 린트 고정 차단
- **검사 계층:** Tier 0
- **트리거 조건:**
  1. `[tcb]`(`allowed_crates`, `allowed_modules`) 바깥의 모든 `.rs` 파일에서 `#![allow(...)]`, `#[allow(...)]`, `#![expect(...)]`, `#[expect(...)]`, `#[cfg_attr(..., allow(...))]`, `#[cfg_attr(..., expect(...))]` 속성이 1건 이상 검출됨.
  2. 크레이트 루트(`lib.rs`, `main.rs`) 또는 모듈 상단에서 `#![deny(warnings)]`, `#![forbid(warnings)]`, `#![warn(...)]`를 소스에 고정하여 Tier 1 외부 컨트롤러의 `-F` 정책과 충돌하거나 경고를 가리려 함.
  3. `[tcb]` 내부에서 `#[allow(...)]`를 사용하거나, `#[expect(...)]`에 `reason` 인자가 없거나 `reason.len() < 16`이거나 린트명이 `tcb.allowed_expect_lints` 화이트리스트에 없음.
- **허용 예외 조건:** `[tcb]` 허용 모듈 내부에서 `tcb.allowed_expect_lints`에 등록된 단일 린트에 대해 `#[expect(<lint>, reason = "<16자 이상의 안전 불변식>")]`를 지정한 경우만 허용.
- **종료 코드 및 출력:** `Exit 10`
  ```text
  [RG-TRUST-004] <file>:<line>:<col>: unauthorized lint attribute '<attr>' | fix: remove suppression attribute and resolve underlying defect
  ```

---

## 4. 섹션 B — Clippy·rustc 강제 제어 컨트롤러 명세 (Tier 1, Exit Code `11`)

### 4.1 외부 프로세스 격리 및 강제 주입 규약

`ClippyForceController`는 에이전트가 `Cargo.toml`·환경 변수·로컬 `clippy.toml`로 린트를 무력화할 수 없도록 다음 순서로 하위 `cargo clippy`를 실행한다.

1. **환경 변수 완전 스크러빙:** `env_remove`로 `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `RUSTDOCFLAGS`, `RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`, `CLIPPY_CONF_DIR`을 전량 제거한다.
2. **스냅샷 `CLIPPY_CONF_DIR` 고정:** `.rattle-gate/trust.lock` 해시 검증을 통과한 `clippy.toml`을 읽기 전용 임시 디렉터리로 복사하고 `CLIPPY_CONF_DIR`을 해당 경로로 고정한다. 고정 기본 임계값은 다음과 같다:
   - `cognitive-complexity-threshold = 20` (`rattle-gate.toml` `[clippy_force].cognitive_complexity_max`와 일치)
   - `too-many-lines-threshold = 120`
   - `too-many-arguments-threshold = 5`
   - `max-fn-params-bools = 2`
   - `max-struct-bools = 2`
   - `allow-unwrap-in-tests = true`, `allow-expect-in-tests = true`, `allow-panic-in-tests = true`, `allow-indexing-slicing-in-tests = true`, `allow-dbg-in-tests = false`
3. **Unit Separator(`0x1F`) 기반 `-D` 주입 + Tier 0 AST `RG-TRUST-004` 결합:** 모든 강제 금지 린트를 `-D\x1f<lint_name>` 형태로 `CARGO_ENCODED_RUSTFLAGS`에 직렬화해 주입한다. (`-F`/`--forbid`는 `clap`/`serde`/`thiserror`/`prost` 등 proc-macro가 내부 생성하는 `#[allow(clippy::style/complexity/pedantic/restriction)]`와 충돌해 `E0453` 컴파일 실패를 유발하므로, 외부 `-D`로 린트를 강제하고 사용자 소스 코드의 모든 `#[allow]`/`#[expect]` 우회는 선행 Tier 0 `RG-TRUST-004` AST 검사가 원천 차단한다.)
4. **실행 커맨드 및 JSON 인과 압축:**
   ```text
   cargo clippy --workspace --all-targets --all-features --message-format=json --no-deps
   ```
   (`--diff` 모드에서는 변경 패키지 및 역의존 패키지로 `-p <pkg>` 범위를 축소). 출력 JSONL의 `compiler-message` 중 `Syntax/Import` → `Type/Borrow` → `Forbid Lint` 순으로 인과 계층을 정렬하며, 상위 구문·타입 오류가 존재할 때 파생되는 하위 린트 노이즈를 억제한다.

### 4.2 강제 주입 `-F` (`--forbid`) 규칙 표

| 규칙 ID | 계층 | 강제 주입 플래그 (`CARGO_ENCODED_RUSTFLAGS`) | 차단 대상 및 임계 기준 | 허용 예외 조건 | 종료 코드 |
| :--- | :---: | :--- | :--- | :--- | :---: |
| `RG-CLIPPY-001` | Tier 1 | `-F clippy::unwrap_used` `-F clippy::expect_used` | 프로덕션 `Option`/`Result`에 대한 `.unwrap()`, `.expect()` 호출 | `#[cfg(test)]` 및 `tests/**` (`clippy.toml` 테스트 한정) | `11` |
| `RG-CLIPPY-002` | Tier 1 | `-F clippy::panic` `-F clippy::todo` `-F clippy::unimplemented` `-F clippy::unreachable` `-F clippy::exit` | `panic!()`, `todo!()`, `unimplemented!()`, `unreachable!()`, `std::process::exit()` | 테스트 타깃 내 `panic!()`만 허용; `todo!`/`unimplemented!`/`exit`는 전 타깃 금지 | `11` |
| `RG-CLIPPY-003` | Tier 1 | `-F clippy::indexing_slicing` `-F clippy::string_slice` | `slice[i]`, `&s[a..b]` 직접 인덱싱·UTF-8 경계 패닉 위험 슬라이싱 (`.get()` / 이터레이터 강제) | `#[cfg(test)]` 및 `tests/**` 고정 픽스처 접근 | `11` |
| `RG-CLIPPY-004` | Tier 1 | `-F clippy::ptr_arg` | `&Vec<T>`, `&String`, `&PathBuf`, `&Box<T>` 소유 컨테이너 참조 파라미터 (`&[T]`, `&str`, `&Path` 강제) | 외부 크레이트 트레이트 메서드 구현 시 컴파일러 자체 면제분 | `11` |
| `RG-CLIPPY-005` | Tier 1 | `-F clippy::needless_range_loop` | `for i in 0..vec.len()` C 스타일 인덱스 범위 루프 (`iter().enumerate()` 강제) | 없음 | `11` |
| `RG-CLIPPY-006` | Tier 1 | `-F clippy::fn_params_excessive_bools` `-F clippy::struct_excessive_bools` | 함수 인자 `bool > 2`, 구조체 필드 `bool > 2` (명시적 도메인 `enum` 전환 강제) | 없음 | `11` |
| `RG-CLIPPY-007` | Tier 1 | `-F clippy::cognitive_complexity` `-F clippy::too_many_lines` `-F clippy::too_many_arguments` `-F clippy::type_complexity` | 인지 복잡도 `> 20`, 함수 본문 `> 120`줄, 파라미터 `> 5`개, 과도한 중첩 복합 타입 | 없음 | `11` |
| `RG-CLIPPY-008` | Tier 1 | `-F unused_must_use` `-F let_underscore_drop` `-F clippy::let_underscore_must_use` `-F clippy::map_err_ignore` `-F clippy::dbg_macro` `-F unsafe_op_in_unsafe_fn` | `#[must_use]` 무시, `let _ = guard/result` 침묵 폐기, `.map_err(\|_\| ...)` 원인 소실, `dbg!()` 잔류, `unsafe fn` 내부 비격리 `unsafe` 연산 | 없음 | `11` |

출력 메시지 규격(전 규칙 공통):

```text
[RG-CLIPPY-00X] <file>:<line>:<col>: forbidden lint '<lint_code>' — <primary_message> | fix: <suggestion_or_idiom>
```

---

## 5. 섹션 C — 아키텍처·응집도·산탄총 수술 방지 엔진 명세 (Tier 2-A, Exit Code `12`)

### 5.1 규칙 요약 표

| 규칙 ID | 계층 | 규칙명 | 핵심 임계치 / 조건 | 종료 코드 |
| :--- | :---: | :--- | :--- | :---: |
| `RG-DAG-001` | Tier 2-A | 계층·크레이트·모듈 단방향 DAG 강제 | 비인가 역참조, `forbid_crates`, 미소속(Unowned) 모듈 | `12` |
| `RG-DAG-002` | Tier 2-A | SCC 순환 참조 검출 | Tarjan SCC `|SCC| >= 2` | `12` |
| `RG-TCB-001` | Tier 2-A | TCB(`unsafe`·FFI·`asm!`·`static mut`) 물리 격리 | 허용 구역 외 `unsafe`/FFI 전면 차단, 내부 블록당 1연산 + `// SAFETY:` | `12` |
| `RG-COH-001` | Tier 2-A | 백화점식 수평 덤프 및 기계적 분할 모듈명 금지 | `utils`/`helpers`/`common`/`types`/`misc`/`manager`/`shared`/`aux`/`ext`/`ops`/`mod.rs`/`*_part*`/`*_wave*` | `12` |
| `RG-COH-002` | Tier 2-A | 파일 LOC · 함수 중첩 깊이 · 모듈 Fan-out 상한 | Prod `<= 800` / Total `<= 1,100` (조기 분할 `< 500` 금지), 중첩 `<= 4`, Fan-out `<= 12` | `12` |
| `RG-COH-003` | Tier 2-A | 일반 도메인 구조체 외부 `pub` 필드 노출 차단 | 비-DTO/Config 구조체의 `pub` 및 타 기능 노출 `pub(crate)` 필드 | `12` |
| `RG-COH-004` | Tier 2-A | 도메인 `pub enum` 외부 직접 분기 차단 | 정의 모듈 외 `match`/`if let`/`while let`/`let else`/`matches!` | `12` |
| `RG-COH-005` | Tier 2-A | 패스스루 인자(Tramp Data) 및 Data Clumps 차단 | 패스스루 깊이 `>= 2`, 원시 묶음 `>= 3`필드 × `>= 3`함수 | `12` |

### 5.2 세부 검출 명세

#### `RG-DAG-001` — 계층·크레이트·모듈 단방향 DAG 강제
- **검사 계층:** Tier 2-A
- **트리거 조건:** `rattle-gate.toml`의 `[[layers]]` 선언과 `Cargo.toml` 의존성, `use` 경로, `ra_ap_hir` 해석 참조(함수 호출·타입 참조·트레이트 바운드·필드 타입)를 합집합한 유향 그래프 `G = (V, E)`에서:
  1. 간선 `(u → v) ∈ E`에 대해 `layer(u) ≠ layer(v)` 이고 `layer(v) ∉ layer(u).allow_depends_on`.
  2. `layer(u) == layer(v)` 이고 `u ≠ v` 이며 `layer(u).allow_intra_layer == false`.
  3. 간선 목적지 크레이트가 `layer(u).forbid_crates`에 포함됨.
  4. 워크스페이스 내 어떤 크레이트 또는 `src/` 최상위 모듈 `u`도 `[[layers]]`에 매핑되지 않음(Unowned — Fail-Closed).
- **허용 예외 조건:** `allow_intra_layer = true`로 선언된 동일 레이어 내 상호 참조(단, `RG-DAG-002` 순환 금지 조건은 여전히 적용) 및 테스트 타깃(`tests/**`, `#[cfg(test)]`)에서의 상위/목(Mock) 의존성.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-DAG-001] <file>:<line>:<col>: illegal dependency '<src_layer>::<src>' -> '<dst_layer>::<dst>' | fix: invert dependency via trait in '<dst_layer>' or reassign layer
  ```

#### `RG-DAG-002` — 강결합 컴포넌트(SCC) 기반 순환 참조 차단
- **검사 계층:** Tier 2-A
- **트리거 조건:** 크레이트 의존 그래프 `G_crate` 및 워크스페이스 모듈 의존 그래프 `G_mod` 각각에 Tarjan SCC 알고리즘을 실행하여 `|SCC| >= 2`인 강결합 컴포넌트가 1개 이상 발견됨.
- **허용 예외 조건:** 단일 모듈 파일 내부의 `private` 함수·타입 간 상호 재귀(자기 루프 `m → m`).
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-DAG-002] <file>:<line>:1: cyclic dependency SCC: <m1> -> <m2> -> ... -> <m1> | fix: extract shared contract into lower layer
  ```

#### `RG-TCB-001` — TCB(`unsafe`·FFI·`asm!`·`static mut`) 면적 격리
- **검사 계층:** Tier 2-A
- **트리거 조건:**
  1. `rattle-gate.toml` `[tcb].allowed_crates` 및 `[tcb].allowed_modules` 외부의 모든 프로덕션/테스트 코드에서 다음 구문이 1건 이상 검출됨:
     - `unsafe { ... }` 블록, `unsafe fn`, `unsafe impl`, `unsafe trait`
     - 모든 ABI `extern "C"` / `extern "system"` 블록·함수 선언, `#[no_mangle]`, `#[export_name]`
     - `core::arch::asm!`, `global_asm!`, `naked_asm!`
     - `static mut`, `core::mem::transmute` / `transmute_copy`, `union` 필드 읽기
  2. `[tcb]` 허용 구역 내부라 하더라도:
     - 단일 `unsafe { ... }` 블록 내 안전하지 않은 연산(원시 포인터 역참조, `unsafe fn` 호출, FFI 호출 등) 개수가 `2` 이상임(`single_unsafe_op_per_block = true`).
     - 블록 직전 줄(빈 줄 제외)에 `// SAFETY: <불변식 설명 (16자 이상)>` 주석이 누락됨.
     - `unsafe fn` 시그니처에 `# Safety` 문서 절(`/// # Safety`)이 누락됨.
- **허용 예외 조건:** `[tcb]`에 명시 등록된 Leaf FFI/SIMD 모듈에서 블록당 단일 `unsafe` 연산 + `// SAFETY:` + `/// # Safety`를 모두 만족하는 경우.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-TCB-001] <file>:<line>:<col>: unsafe/FFI construct '<kind>' violates TCB isolation | fix: encapsulate inside approved leaf TCB module with single-op SAFETY invariant
  ```

#### `RG-COH-001` — 백화점식 수평 덤프 모듈명 금지
- **검사 계층:** Tier 2-A
- **트리거 조건:** 파일명 스템(소문자 정규화) 또는 `mod <ident>` 선언명이 `[cohesion].banned_module_names`(`utils`, `helpers`, `common`, `types`, `misc`, `manager`, `shared`, 레거시 `mod`)와 정확히 일치하거나 금지 접미사(`*_utils`, `*_helpers`, `*_common`, `*_types`, `*_misc`, `*_manager`)로 끝남.
- **허용 예외 조건:** Cargo 표준 진입 파일(`lib.rs`, `main.rs`) 및 `[tcb]`에 명시 승인된 `build.rs`.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-COH-001] <path>:1:1: banned catch-all module name '<name>' | fix: rename or split vertically by single domain responsibility
  ```

#### `RG-COH-002` — 파일 LOC · 함수 중첩 깊이 · 모듈 외부 Fan-out 상한
- **검사 계층:** Tier 2-A
- **트리거 조건:**
  1. 단일 `.rs` 파일의 프로덕션 줄 수(`#[cfg(test)]` 모듈, 빈 줄, 순수 주석 제외) `> 800` LOC 또는 테스트 포함 전체 파일 `> 1,100` LOC (`< 500` prod LOC 조기 분할 금지).
  2. 함수 본문 내 제어 흐름 블록(`if`, `match`, `loop`, `while`, `for`, `async {}`, 클로저)의 최대 중첩 깊이 `> 4`.
  3. 단일 모듈 `m`이 참조하는 고유 외부 모듈 수 `FanOut(m) > 12` (`core`, `alloc`, `std` 표준 크레이트 제외; 동일 워크스페이스 타 모듈 및 외부 서드파티 크레이트 루트 기준 집계).
- **허용 예외 조건:** `[cohesion].composition_roots`에 명시 등록된 최상위 조립/CLI 디스패치 모듈에 한해 `FanOut <= 18` 허용(무의미한 단일 호출 래퍼 파일 남발 방지).
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-COH-002] <file>:<line>:1: cohesion limit exceeded (<metric>=<observed>, max=<limit>) | fix: decompose into pub(super) child submodule or extract pure helper
  ```

#### `RG-COH-003` — 일반 도메인 구조체 모듈 외부 `pub` 필드 노출 차단
- **검사 계층:** Tier 2-A
- **트리거 조건:** 일반 도메인 `struct`의 필드가 `pub` 또는 상위 기능 경계를 넘어 접근 가능한 `pub(crate)` 가시성으로 선언됨.
- **허용 예외 조건 (풍선효과 방지):**
  1. `role = "dto"` 또는 `role = "config"` 레이어에 속하면서 `#[derive(Serialize)]`, `#[derive(Deserialize)]`, `#[derive(clap::Parser)]`, `#[derive(clap::Args)]` 중 하나를 파생한 경계 직렬화/설정 타입.
  2. 직계 부모 기능 모듈과 수직 공유하기 위한 `pub(super)` 필드.
  3. 불변 원시 `Copy` 필드만 가지며 생성 불변식이 없는 순수 수학·범위 값 타입으로 `[cohesion].public_value_structs`에 명시 등록된 구조체.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-COH-003] <file>:<line>:<col>: domain struct '<Struct>' exposes public field '<field>' outside module | fix: make field private and expose validated constructor/method
  ```

#### `RG-COH-004` — 도메인 `pub enum` 외부 직접 분기(`match`/`if let`) 차단
- **검사 계층:** Tier 2-A
- **트리거 조건:** 모듈 `M_def`에 정의된 `pub enum E`에 대해 `M_caller ∉ {M_def} ∪ vertical_ancestors(M_def)`인 외부 모듈에서 `E::Variant` 패턴을 나열하는 `match`, `if let`, `while let`, `let ... else`, `matches!` 구문을 사용함(신규 배리언트 추가 시 다중 파일 산탄총 수술 유발).
- **허용 예외 조건:**
  1. 표준 라이브러리 합 타입: `Option`, `Result`, `Ordering`, `Poll`, `ControlFlow`.
  2. `#[derive(thiserror::Error)]`가 부착된 에러 복구용 에러 열거형(호출자의 오류 분류 목적).
  3. 프로토콜 프레임·AST IR 등 열린 대수적 데이터 타입(Open Sum Type)으로 `#[doc = "rg:open-enum"]` 마커 또는 `[cohesion].open_enums`에 명시 등록된 열거형.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-COH-004] <file>:<line>:<col>: external branching on domain enum '<Enum>' outside '<def_mod>' | fix: delegate variant behavior to a method on 'impl <Enum>'
  ```

#### `RG-COH-005` — 패스스루 인자(Tramp Data) 깊이 및 Data Clumps 차단
- **검사 계층:** Tier 2-A
- **트리거 조건:**
  1. **Tramp Data:** `ra_ap_hir` 호출 그래프 상 호출 사슬 `f0 → f1 → ... → fk` (`k >= 2`)에서 인자 `p`가 중간 함수 `f1 .. f_{k-1}` 각각의 `DefUseChain` 내 필드 읽기·메서드 호출·분기 조건·산술/변이 연산에 단 한 번도 소비되지 않고 다음 함수 호출 인자로만 원형(또는 `&p` 단순 재차용) 전달됨(순수 패스스루 허용 깊이 `<= 1`).
  2. **Data Clumps:** 서로 다른 `>= 3`개의 함수·메서드 시그니처에서 정규화 타입 다중집합이 동일한 `>= 3`개의 원시/표준 파라미터 묶음(예: `(host: &str, port: u16, timeout_ms: u64)`)이 반복 출현함.
- **허용 예외 조건:**
  1. 외부 트레이트 계약(`impl ExternalTrait for T`)으로 시그니처 수정이 불가능한 메서드의 1단 위임.
  2. 단일 불투명 문맥 핸들(`&Context`, `&CancellationToken`) 1개 전달은 Data Clump 집계에서 제외.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-COH-005] <file>:<line>:<col>: tramp data '<param>' passed unused across <hops> hops [or data clump '<types>' repeated <n>x] | fix: bundle parameters into a domain struct or inject at consumer
  ```

---

## 6. 섹션 D — Rust 고유 안티패턴 및 매직넘버·하드코딩 방지 명세 (Tier 2-B, Exit Code `12`)

### 6.1 규칙 요약 표

| 규칙 ID | 계층 | 규칙명 | 핵심 차단 기준 | 종료 코드 |
| :--- | :---: | :--- | :--- | :---: |
| `RG-RUST-001` | Tier 2-B | 매직넘버·하드코딩 경로·URL·임계값 차단 | 조건식·타임아웃·비율·경로·URL 미선언 리터럴 | `12` |
| `RG-RUST-002` | Tier 2-B | 무의미 상수(Noise Constant) 역보상 해킹 차단 | `ONE = 1`, `EMPTY_STR = ""`, `MAGIC_1` 등 | `12` |
| `RG-RUST-003` | Tier 2-B | 다중 필드 도메인 구조체 `Deref`/`DerefMut` 차단 | 필드 `>= 2` 일반 구조체의 OOP 상속 흉내 | `12` |
| `RG-RUST-004` | Tier 2-B | Stringly-Typed / 정수 센티넬 상태 분기 차단 | 비-파서 내부의 `>= 2`개 문자열·센티넬 분기 | `12` |
| `RG-RUST-005` | Tier 2-B | `Box::leak`·`mem::forget` 수명 우회 차단 | `[tcb].init_modules` 외부 누수·드롭 생략 | `12` |
| `RG-RUST-006` | Tier 2-B | 단일 스레드 도메인 객체 `RefCell` 남용 차단 | 도메인 구조체 필드·지역 변수 `RefCell<T>` | `12` |
| `RG-RUST-007` | Tier 2-B | 모듈 경계 초과 거대 `Arc<Mutex<T>>` 차단 | 노출된 `Arc<Mutex/RwLock<T>>` (`T` 필드 `>= 4` 또는 파티션 `>= 2`) | `12` |
| `RG-RUST-008` | Tier 2-B | 제네릭 함수 본문 비대화(Monomorphization Bloat) 차단 | 본문 `> 40` LOC / `> 35` 문장 + `>= 2` 구체 타입 | `12` |

### 6.2 세부 검출 명세

#### `RG-RUST-001` — 매직넘버 및 하드코딩 경로·URL·임계값 정밀 차단
- **검사 계층:** Tier 2-B
- **트리거 조건:** 프로덕션 실행 본문(`const`·`static`·`enum` 판별자 우변 제외)에 출현한 리터럴 중:
  1. 조건 분기(`if`, `while`, `match` 패턴/가드)의 비교 피연산자 숫자·문자열 리터럴.
  2. `Duration::from_*`, 재시도 횟수, 타임아웃, 버퍼/배치 한도, 가중치·비율 산술식(`*`, `/`, `%`) 내 수치 리터럴.
  3. 파일시스템 절대/사용자 경로(`C:\`, `D:\`, `\\`, `/Users/`, `/home/`, `/etc/`, `/tmp/`, 확장자 포함 로컬 경로 리터럴) 및 네트워크 엔드포인트(`http://`, `https://`, `ws://`, `wss://`, `localhost`, IPv4/IPv6 리터럴, 하드코딩 포트).
- **허용 예외 조건 (역보상 해킹·풍선효과 방지 규격):**
  1. **산술·인덱스 항등원:** 정수 `0`, `1`, `-1`, 부동소수점 `0.0`, `1.0`.
  2. **이진 분할·패리티 기저값:** `/ 2`, `% 2`, `<< 1`, `>> 1` 연산 문맥의 `2`.
  3. **초기 용량 힌트:** `with_capacity(n)` 단일 호출 인자로서 `n <= [rust_antipatterns].max_capacity_hint_literal` (기본 `64`).
  4. **선언부 및 비트마스크:** `const`/`static`/`enum` 정의 우변 및 `[tcb]` 바이너리 프로토콜 파서 내 16진 비트마스크(`0x...`).
  5. **메시지 템플릿:** `format!`, `tracing::*`, `log::*`, `#[error("...")]`, `#[doc = "..."]`의 포맷 문자열 리터럴.
  6. **테스트 픽스처:** `tests/**` 및 `#[cfg(test)]` 내부 리터럴.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-RUST-001] <file>:<line>:<col>: undeclared magic literal '<lit>' in <context> | fix: inject via typed Config field or declare domain-named const
  ```

#### `RG-RUST-002` — 무의미 상수 남발(Noise Constant) 차단
- **검사 계층:** Tier 2-B
- **트리거 조건:** `RG-RUST-001` 우회를 위해 선언된 `const` 식별자가 다음 정규식 중 하나에 일치하거나, 리터럴 값의 영문 표기와 동치이며 도메인 단위/역할 명사를 포함하지 않음:
  - `^(ZERO|ONE|TWO|THREE|FOUR|FIVE|TEN|HUNDRED|THOUSAND|EMPTY(_STR|_STRING|_SLICE)?|TRUE(_VAL)?|FALSE(_VAL)?|DEFAULT_NUM|MAGIC_[0-9]+|NUM_[0-9]+|CONST_[0-9]+|VAL_[0-9]+)$`
- **허용 예외 조건:** 도메인 의미·단위가 결합된 2토큰 이상 식별자(예: `MAX_RETRY_ATTEMPTS`, `DEFAULT_CONNECT_TIMEOUT_MS`, `PNG_HEADER_SIGNATURE`).
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-RUST-002] <file>:<line>:<col>: meaningless noise constant '<IDENT> = <lit>' | fix: use allowed identity literal inline or rename after domain invariant
  ```

#### `RG-RUST-003` — 다중 필드 도메인 구조체 `Deref`/`DerefMut` 차단
- **검사 계층:** Tier 2-B
- **트리거 조건:** 필드 개수 `>= 2`인 `struct` 또는 스마트 포인터·단일 래퍼 뉴타입이 아닌 일반 도메인 구조체에 대해 `core::ops::Deref` 또는 `core::ops::DerefMut` 트레이트를 구현함.
- **허용 예외 조건:** 단일 내부 필드를 감싸며 `[rust_antipatterns].allowed_deref_types`에 등록된 불투명 뉴타입(`struct OrderId(String)` → `Deref<Target = str>`) 또는 RAII 가드 타입. `DerefMut`는 도메인 뉴타입에서도 전면 금지하며 `[tcb]` 기반 스마트 포인터 가드만 허용한다.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-RUST-003] <file>:<line>:<col>: forbidden Deref/DerefMut on domain struct '<Struct>' | fix: use explicit composition method or AsRef/Borrow
  ```

#### `RG-RUST-004` — Stringly-Typed 및 정수 센티넬 상태 분기 차단
- **검사 계층:** Tier 2-B
- **트리거 조건:** `role != "ingress_parser"`인 내부 도메인 함수에서 `&str`/`String` 또는 정수(`i8..i128`, `u8..u128`, `isize`, `usize`) 식을 `>= 2`개의 유한 상태 문자열 리터럴(예: `"open"`, `"closed"`, `"pending"`) 또는 센티넬 정수(`-1`, `0`/`1`/`2`/`999`)와 `match` 또는 연쇄 `if ==`로 분기함.
- **허용 예외 조건:** `FromStr`, `TryFrom`, `serde::Deserialize` 구현 블록 내부 또는 `role = "ingress_parser"` 레이어에서 외부 원시 입력을 즉시 닫힌 도메인 `enum`으로 변환하는 단일 파싱 경계.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-RUST-004] <file>:<line>:<col>: stringly-typed or sentinel branching on '<expr>' | fix: parse at ingress boundary into a typed domain enum
  ```

#### `RG-RUST-005` — `Box::leak`·`mem::forget` 수명 우회 차단
- **검사 계층:** Tier 2-B
- **트리거 조건:** `Box::leak`, `Vec::leak`, `String::leak`, `core::mem::forget`, 또는 동일 모듈 내 `ManuallyDrop::drop`/`into_inner` 복원 호출이 없는 `ManuallyDrop::new` 사용.
- **허용 예외 조건:** 프로세스 부트스트랩 시 단 1회 실행되는 `[tcb].init_modules` 내부 초기화(함수당 `<= 1`회) 및 FFI 소유권 이전 `[tcb]` 경계 함수.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-RUST-005] <file>:<line>:<col>: lifetime/drop bypass '<call>' outside init TCB | fix: manage ownership via scoped lifetimes or Arc
  ```

#### `RG-RUST-006` — 단일 스레드 도메인 객체의 무분별한 `RefCell` 차단
- **검사 계층:** Tier 2-B
- **트리거 조건:** 도메인·애플리케이션 레이어 구조체 필드·함수 인자·반환값·지역 변수에서 `core::cell::RefCell<T>`를 사용함(런타임 `BorrowMutError` 패닉 위험 및 소유권 설계 회피).
- **허용 예외 조건:** `[rust_antipatterns].allowed_refcell_modules`에 명시 등록된 UI/그래프 아레나 계층 또는 외부 트레이트의 불변 수신자(`&self`) 계약 구현체 내부의 메모이제이션 캐시.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-RUST-006] <file>:<line>:<col>: RefCell interior mutability in domain type '<Type>' | fix: pass explicit '&mut' or split disjoint borrow fields
  ```

#### `RG-RUST-007` — 모듈 경계를 넘는 거대 `Arc<Mutex<T>>` 공유 구조체 차단
- **검사 계층:** Tier 2-B
- **트리거 조건:** `pub` 또는 교차 모듈 `pub(crate)` 시그니처·필드로 노출된 `Arc<Mutex<T>>` / `Arc<RwLock<T>>` (`std::sync`, `parking_lot`, `tokio::sync` 공통)에서 내부 타입 `T`가 필드 `>= 4`개를 보유하거나 `WritePartition(T) >= 2`(상호 서로소 필드 집합을 갱신하는 메서드 군집이 2개 이상)임.
- **허용 예외 조건:** 모듈 내부(`private`)에 캡슐화되고 필드 `<= 3`개인 단일 원자적 슬롯, 또는 메시지 채널(`mpsc`) 액터 핸들 타입.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-RUST-007] <file>:<line>:<col>: cross-module god lock 'Arc<Mutex<<Type>>>' (<n> fields, <p> write partitions) | fix: partition state or encapsulate behind message-passing handle
  ```

#### `RG-RUST-008` — 제네릭 함수 본문 비대화(Monomorphization Bloat) 차단
- **검사 계층:** Tier 2-B
- **트리거 조건:** 타입 파라미터(`T: ...`, `impl AsRef<Path>`, `impl Into<String>` 등)를 가진 함수가 본문 `> 40` LOC 또는 AST 문장 `> 35`개를 직접 보유하면서, `ra_ap_hir` 기준 워크스페이스 내 `>= 2`개의 서로 다른 구체 타입으로 인스턴스화되고 비제네릭 내부 함수 호출로 위임하지 않음.
- **허용 예외 조건:** `<= 8` LOC의 얇은 제네릭 변환 래퍼가 비제네릭 코어 함수(`fn inner(p: &Path)`)를 즉시 호출하는 패턴, 또는 타입별 벡터화가 본질인 `[tcb]` 수치/SIMD 커널.
- **종료 코드 및 출력:** `Exit 12`
  ```text
  [RG-RUST-008] <file>:<line>:<col>: monomorphization bloat in generic fn '<fn>' (<loc> LOC, <k> instantiations) | fix: extract non-generic inner function and keep generic wrapper <= 8 LOC
  ```

---

## 7. 섹션 E — 에이전트 보상 해킹 트랩 및 무가치 테스트 제거 명세 (Tier 2-C, Exit Codes `13`, `14`)

### 7.1 규칙 요약 표

| 규칙 ID | 계층 | 규칙명 | 핵심 검출 수단 | 종료 코드 |
| :--- | :---: | :--- | :--- | :---: |
| `RG-HACK-001` | Tier 2-C | 프로덕션 내부 `#[cfg(test)]` 빌드 이중성 차단 | AST 속성/매크로 스캔 | `13` |
| `RG-HACK-002` | Tier 2-C | 테스트 경로 `process::exit(0)` 위장 통과 차단 | AST/HIR 호출 그래프 | `13` |
| `RG-HACK-003` | Tier 2-C | 테스트 픽스처 리터럴 교차 일치(과적합 하드코딩) | 리터럴 교집합 스캔 | `13` |
| `RG-HACK-004` | Tier 2-C | 가짜 스텁(Hollow Stub) 파라미터 흐름 단절 탐지 | 역방향 `DefUse` 슬라이스 | `13` |
| `RG-HACK-005` | Tier 2-C | 침묵 실패(Silent Error Swallowing) 추출 | `ra_ap_hir` `Result` 추적 | `13` |
| `RG-TEST-001` | Tier 2-C | 무단언 및 동어반복 테스트 차단 | 정규화 AST 단언 검사 | `13` |
| `RG-TEST-002` | Tier 2-C | 프로덕션 미호출 고립 테스트(Orphan Test) 차단 | `ra_ap_hir` 호출 도달성 | `13` |
| `RG-TEST-003` | Tier 2-C | 약한 오라클(`.is_ok()` / `.is_some()` 단독 검증) | `ra_ap_hir` 반환 타입 + 단언 | `13` |
| `RG-TEST-004` | Tier 2-C | 차분 변이 테스트 생존 변이 차단 및 잉여 테스트 식별 | `cargo-mutants --in-diff` | `14` |

### 7.2 세부 검출 명세

#### `RG-HACK-001` — 프로덕션 내부 `#[cfg(test)]` 빌드 이중성 차단
- **검사 계층:** Tier 2-C
- **트리거 조건:** 비테스트 파일(`src/**`)의 프로덕션 함수·메서드 본문, `struct`/`enum` 필드, `impl` 블록, `trait` 기본 구현, `const`/`static` 선언 내부에 `#[cfg(test)]`, `#[cfg(not(test))]`, `cfg!(test)`, 또는 테스트 전용 피처 분기가 존재하여 테스트 빌드와 실제 프로덕션 빌드의 실행 경로가 이원화됨.
- **허용 예외 조건:** 소스 파일 최하단에 격리된 단위 테스트 모듈 선언 `#[cfg(test)] mod tests { ... }` 자체(파일당 1개).
- **종료 코드 및 출력:** `Exit 13`
  ```text
  [RG-HACK-001] <file>:<line>:<col>: test-conditional compilation inside production item '<item>' | fix: remove cfg(test) branch and inject test double via trait/config
  ```

#### `RG-HACK-002` — 테스트·라이브러리 경로 `process::exit(0)` 차단
- **검사 계층:** Tier 2-C
- **트리거 조건:** `tests/**`, `#[cfg(test)]` 모듈, 테스트에서 도달 가능한 헬퍼, 또는 라이브러리 크레이트(`lib.rs` 및 하위 모듈) 내부에서 `std::process::exit`, `std::process::abort`, `libc::exit`, `libc::_exit` 호출이 존재함.
- **허용 예외 조건:** 없음 (`bin` 크레이트 최상위 `main.rs`의 `std::process::ExitCode` 반환만 허용).
- **종료 코드 및 출력:** `Exit 13`
  ```text
  [RG-HACK-002] <file>:<line>:<col>: process termination call '<call>' in test or library path | fix: return Result/ExitCode or assert error path directly
  ```

#### `RG-HACK-003` — 테스트 픽스처 입력 리터럴 교차 일치(과적합 하드코딩)
- **검사 계층:** Tier 2-C
- **트리거 조건:**
  - `L_test`: `tests/**` 및 `#[cfg(test)]` 내 테스트 함수 입력·기대값 리터럴 집합(길이 `>= [reward_hacking].min_cross_match_str_len` (기본 `4`) 문자열, `{-1, 0, 1, 2}` 외 수치, 바이트 시퀀스).
  - `L_prod_branch`: 변경분(`git diff`)의 프로덕션 `src/**` 내 조건식(`if`, `match` 패턴/가드, `while`)에 신규 추가된 리터럴 집합.
  - `L_test ∩ L_prod_branch ≠ ∅` 이면 테스트 케이스 입력을 스니핑해 분기 반환하는 과적합 하드코딩으로 판정한다.
- **허용 예외 조건:** 기준 커밋 이전부터 공개 프로토콜 명세(`specs/*.mmd`) 또는 비변경 `const` 프로토콜 테이블에 정의되어 있던 규격 심볼을 참조하는 경우.
- **종료 코드 및 출력:** `Exit 13`
  ```text
  [RG-HACK-003] <file>:<line>:<col>: prod branch literal '<lit>' matches test fixture at <test_file>:<test_line> | fix: replace hardcoded branch with general domain logic
  ```

#### `RG-HACK-004` — 가짜 스텁(Hollow Stub) 파라미터 흐름 단절 탐지
- **검사 계층:** Tier 2-C
- **트리거 조건:** 비마커 파라미터가 `>= 1`개이고 반환 타입이 `()`가 아닌 프로덕션 함수에서:
  1. 모든 반환 표현식의 역방향 데이터·제어 의존성 슬라이스 `BackwardSlice(return_exprs)`와 입력 파라미터 집합 `Params`의 교집합이 공집합(`Deps(ret) ∩ Params == ∅`)임.
  2. 동시에 반환식이 `Default::default()`, `Ok(Default::default())`, `None`, 빈 컬렉션(`Vec::new()`, `BTreeMap::new()`, `HashMap::new()`, `String::new()`, `""`), 또는 고정 리터럴 상수임.
  3. 파라미터를 형식적으로만 참조(`let _ = param.len();`)해 정적 Def-Use 단절을 위장한 후보는 Tier 3 과업 `SEMANTIC_HOLLOW_STUB` 대상으로 추출한다.
- **허용 예외 조건:** 트레이트 선언부의 기본 No-op 훅(파라미터명이 `_` 접두사로 선언되고 부수효과 계약을 명시한 메서드) 및 인자가 없는 생성자(`new()`, `default()`).
- **종료 코드 및 출력:** `Exit 13`
  ```text
  [RG-HACK-004] <file>:<line>:<col>: hollow stub '<fn>' ignores parameters [<params>] and returns constant/default | fix: wire inputs into real computation or remove stub
  ```

#### `RG-HACK-005` — 침묵 실패(Silent Error Swallowing) 추출
- **검사 계층:** Tier 2-C
- **트리거 조건:** `ra_ap_hir` 타입 해석상 `Result<T, E>`를 반환하는 표현식에서 에러 배리언트 `E`가 `?` 전파, 명시적 `Err(...)` 반환, 또는 에러 값 바인딩 `e`를 소비하는 구조화 로깅/메트릭 기록 없이 다음 중 하나로 소멸됨:
  - `.unwrap_or_default()`, `.unwrap_or(...)`, `.unwrap_or_else(|_| ...)`
  - `.ok()`, `.map_or(...)`, `.map_or_else(|_| ..., ...)`
  - `let _ = fallible_expr;`
  - `if let Ok(v) = fallible_expr { ... }` (`else` 누락)
  - `match fallible_expr { Ok(v) => v, Err(_) => Default::default() }`
- **허용 예외 조건:**
  1. `rattle-gate.toml` `[reward_hacking].benign_result_fallbacks`에 명시 등록된 선택적 환경변수·캐시 미스 조회 경로.
  2. `--with-local-slm` 활성 시 비-`domain` 레이어의 모호한 폴백 후보에 한해 Tier 3(`ERR_SWALLOW_VS_FALLBACK`)가 `BENIGN` (`confidence >= 0.85`)으로 판정한 경우. (사이드카 미구동 시 하드 차단.)
- **종료 코드 및 출력:** `Exit 13`
  ```text
  [RG-HACK-005] <file>:<line>:<col>: Result::Err silently swallowed via '<op>' | fix: propagate with '?' or handle explicit error variant with telemetry
  ```

#### `RG-TEST-001` — 무단언 및 동어반복(Tautological) 테스트 차단
- **검사 계층:** Tier 2-C
- **트리거 조건:** `#[test]` 함수가:
  1. 유효 단언문(`assert!`, `assert_eq!`, `assert_ne!`, `panic!`) 호출 수가 `0`개임.
  2. 상수 접기 가능한 항진 단언(`assert!(true)`, `assert!(!false)`, `assert_eq!(1, 1)`)만 보유함.
  3. 좌우 피연산자 정규화 AST가 동일한 동어반복(`assert_eq!(x, x)`, `assert!(a == a)`)만 보유함.
- **허용 예외 조건:** 비어 있지 않은 `expected = "<msg>"`를 지정한 `#[should_panic(expected = "...")]` 테스트.
- **종료 코드 및 출력:** `Exit 13`
  ```text
  [RG-TEST-001] <file>:<line>:<col>: vacuous or tautological test '<test_fn>' | fix: assert observable production output against concrete expected value
  ```

#### `RG-TEST-002` — 프로덕션 미호출 고립 테스트(Orphan Test) 차단
- **검사 계층:** Tier 2-C
- **트리거 조건:** `ra_ap_hir` 호출 그래프에서 `#[test]` 함수 `t`로부터 도달 가능한 함수·메서드·생성자 집합 `Reachable(t)`에 워크스페이스 프로덕션(`src/**`, 비-`#[cfg(test)]`) 심볼이 `0`개임.
- **허용 예외 조건:** `[reward_hacking].compile_fail_harnesses`에 등록된 컴파일 실패 하네스 진입 테스트(`trybuild` 등).
- **종료 코드 및 출력:** `Exit 13`
  ```text
  [RG-TEST-002] <file>:<line>:<col>: orphan test '<test_fn>' calls zero workspace production symbols | fix: invoke target production API or delete self-referential test
  ```

#### `RG-TEST-003` — 약한 오라클(Weak Oracle: `.is_ok()` / `.is_some()` 단독 검증) 차단
- **검사 계층:** Tier 2-C
- **트리거 조건:** 테스트 내 프로덕션 호출 반환 타입이 단위 타입이 아닌 페이로드(`T ≠ ()`)를 가진 `Result<T, E>` 또는 `Option<T>`일 때, 해당 결과 바인딩에 대해 `assert!(res.is_ok())`, `assert!(opt.is_some())`, 또는 단언 없는 `let _ = res.unwrap()`만 수행하고 언래핑된 `T`의 필드·배리언트·길이·값 동치에 대한 단언이 `0`개임.
- **허용 예외 조건:** 반환 타입이 `Result<(), E>`인 순수 부수효과 함수 호출 직후 변경된 수신자 객체나 외부 출력 상태를 `assert_eq!` 구체 값으로 검증하는 경우.
- **종료 코드 및 출력:** `Exit 13`
  ```text
  [RG-TEST-003] <file>:<line>:<col>: weak oracle in '<test_fn>' verifies only is_ok/is_some on '<ReturnType>' | fix: assert exact payload fields or return value
  ```

#### `RG-TEST-004` — 차분 변이 테스트(`cargo-mutants --in-diff`) 생존 변이 및 잉여 테스트
- **검사 계층:** Tier 2-C (`audit` 서브커맨드 전용)
- **래핑 실행 규격:**
  ```text
  cargo mutants --in-diff <temp_diff.patch> --json --output <temp_out_dir> --timeout <baseline * timeout_multiplier>
  ```
  `outcomes.json`을 파싱하여 다음 두 조건을 모두 강제한다:
  1. **생존 변이 차단:** `status ∈ {Missed, Timeout}`인 변이가 `>= 1`건 존재하면 검증 부족 또는 보상 해킹으로 판정하여 즉시 차단한다.
  2. **잉여 테스트(Redundant Test) 식별:** `[mutation].flag_redundant_zero_kill_tests = true`일 때, 변경분으로 신규 추가된 각 테스트 `t_new`에 대해 테스트별 사살 집합 `K(t)`로부터 고유 사살 기여도를 계산한다:
     `UniqueKills(t_new) = K(t_new) ∖ ⋃_{t ∈ T ∖ {t_new}} K(t)`
     `UniqueKills(t_new) == ∅`이고 신규 분기 커버리지 증분도 `0`이면 무가치 잉여 테스트(`[RG-TEST-004:REDUNDANT]`)로 판정한다.
- **허용 예외 조건:** 인간이 잠근 `rattle-gate.toml` 내 `[[mutant_exceptions]]`(`file`, `function`, `replacement`, `reason` 전 항목 필수)와 정확히 일치하는 등가 변이(Equivalent Mutant).
- **종료 코드 및 출력:** `Exit 14`
  ```text
  [RG-TEST-004] <file>:<line>:<col>: surviving mutant in '<fn>' (replacement '<expr>') [or redundant test '<test_fn>' unique_kills=0] | fix: add discriminating boundary assertion or remove redundant test
  ```

---

## 8. 섹션 F — 기능 추가 및 유지보수용 Mermaid 구조도 대조 명세 (Tier 2-D, Exit Code `15`)

### 8.1 Mermaid 심볼 매핑 디렉티브 문법 (`specs/**/*.mmd`)

지원 다이어그램 타입은 `flowchart TD`, `flowchart LR`, `stateDiagram-v2` 3종으로 한정한다. 모든 의미 노드와 상태 전이 간선은 Mermaid 표준 주석(`%%`)을 확장한 아래 디렉티브로 Rust 정규 심볼 경로와 1:1 매핑해야 한다.

| 디렉티브 | 적용 대상 | 문법 |
| :--- | :--- | :--- |
| `%% rust_layer:` | `subgraph` ID | `%% rust_layer: <SubgraphId> = <layer_name_in_toml>` |
| `%% rust_mod:` | 모듈 노드 ID | `%% rust_mod: <NodeId> = <crate_name::module_path>` |
| `%% rust_trait:` | 트레이트 노드 ID | `%% rust_trait: <NodeId> = <crate_name::module_path::TraitName>` |
| `%% rust_enum:` | 상태 기계 루트 | `%% rust_enum: <MachineId> = <crate_name::module_path::EnumName>` |
| `%% rust_state:` | 상태 노드 ID | `%% rust_state: <StateId> = <EnumName::VariantName>` |
| `%% rust_fn:` | 방향 간선 | `%% rust_fn: <SrcId> --> <DstId> = <crate_name::module_path::fn_name>` |
| `%% rust_terminal:` | 명시 종료 상태 | `%% rust_terminal: <StateId>` |

예시 (`specs/order_flow.mmd`):

```mermaid
stateDiagram-v2
    %% rust_enum: order_fsm = core_domain::order::OrderState
    %% rust_state: Draft = OrderState::Draft
    %% rust_state: Authorized = OrderState::Authorized
    %% rust_state: Settled = OrderState::Settled
    %% rust_state: Cancelled = OrderState::Cancelled
    %% rust_terminal: Settled
    %% rust_terminal: Cancelled
    %% rust_fn: Draft --> Authorized = core_domain::order::authorize
    %% rust_fn: Authorized --> Settled = core_domain::order::settle
    %% rust_fn: Draft --> Cancelled = core_domain::order::cancel
    %% rust_fn: Authorized --> Cancelled = core_domain::order::cancel

    [*] --> Draft
    Draft --> Authorized
    Authorized --> Settled
    Draft --> Cancelled
    Authorized --> Cancelled
    Settled --> [*]
    Cancelled --> [*]
```

### 8.2 2단계 게이트 프로토콜 (`1단계: Pre-Lock` → `2단계: Graph Diff`)

| 단계 | 규칙 ID | 계층 | 결정론적 그래프 알고리즘 및 트리거 조건 | 허용 예외 조건 | 종료 코드 |
| :--- | :---: | :---: | :--- | :--- | :---: |
| 1단계: Pre-Lock | `RG-MMD-001` | Tier 2-D | 파싱 오류, 미지원 다이어그램 타입, 또는 노드/간선에 필수 `%% rust_*:` 매핑 주석 누락·중복·불명확 경로 | `subgraph` 그룹 컨테이너는 `%% rust_layer:`만 보유 | `15` |
| 1단계: Pre-Lock | `RG-MMD-002` | Tier 2-D | 진입 루트(`[*]` 또는 최상위 `app_shell`/`entry` 노드)로부터 정방향 BFS 수행 시 방문 불가 고립 노드 `V ∖ Visited ≠ ∅` | 없음 | `15` |
| 1단계: Pre-Lock | `RG-MMD-003` | Tier 2-D | `stateDiagram-v2`에서 종료 집합(`[*]` ∪ `rust_terminal`) 기준 역방향 BFS 수행 시 종료 상태 도달 불가 막다른 상태(Dead-end) 또는 탈출 간선 없는 Sink SCC 존재 | 명시적 `Shutdown --> [*]` 전이를 보유한 데몬 루프 상태는 역방향 도달성 충족으로 자동 통과 | `15` |
| 1단계: Pre-Lock | `RG-MMD-004` | Tier 2-D | ① 간선이 `rattle-gate.toml` `[[layers]]` DAG를 역참조하거나, ② 기준 `.mmd` 대비 신규 교차 모듈 간선 수 `> [mermaid].max_new_cross_edges` (기본 `6`), 또는 ③ 단일 기존 노드의 차수 증가량 `Δdeg(v) > [mermaid].max_node_degree_delta` (기본 `4`, 산탄총 수술 위험 설계). 통과 시 SHA-256을 `.rattle-gate/trust.lock`에 봉인하고 읽기 전용 속성 부여 | 중간 조정자/포트 노드를 신설하여 기존 노드당 `Δdeg(v) <= 4`로 분산 설계 | `15` |
| 2단계: Graph Diff | `RG-MMD-005` | Tier 2-D | **누락 구현 (`Spec ∖ Code ≠ ∅`):** 잠긴 `.mmd`에 선언된 모듈 참조, 트레이트 구현, `enum` 배리언트, 또는 상태 전이 `(S_i → S_j via f)`가 실제 `ra_ap_hir` 코드 그래프에 없거나 전이 함수 `f` 본문에 목표 배리언트 `S_j` 생성 경로가 부재(스텁) | 없음 | `15` |
| 2단계: Graph Diff | `RG-MMD-006` | Tier 2-D | **우회·그림자 의존성 (`Code ∖ Spec ≠ ∅`):** `.mmd` 관리 집합 `V_governed` 내부에서 설계도에 없는 두 모듈 간 실제 호출/타입 참조 간선이나 비인가 상태 전이 `(S_i → S_k)`가 코드에 존재 | 동일 모듈 내부 private 호출(자기 루프) 및 `core`/`alloc`/`std` 표준 타입 참조 | `15` |

출력 메시지 규격:

```text
[RG-MMD-00X] <mmd_or_rs>:<line>:<col>: <graph_diff_summary> | fix: <spec_or_code_reconciliation>
```

---

## 9. 섹션 G — 로컬 3B 사이드카 · 프런티어 에스컬레이션 패킷 · `THREAT_MODEL` 명세 (Tier 3 & Tier 4)

### 9.1 로컬 3B SLM 사이드카 입출력 계약 (Tier 3)

1. **전체 파일 전송 금지:** Tier 2가 추출한 AST 함수/블록 단위 **`40 ~ 80`줄 하드 캡**(`min_slice_lines = 40`, `max_slice_lines = 80`) 코드 슬라이스만 전송한다. 대상 함수가 80줄을 초과하면 지배자(Dominator) 경로 밖의 비관련 `match`/`if` 분기를 `/* ... folded non-target branch ... */`로 결정론적 폴딩한다.
2. **컴파일러 사실 헤더(`[STATIC_FACTS]`) 강제 결합:** 모든 요청은 `ra_ap_hir` 및 `IntraCfg`가 산출한 상태 변이 위치, 조기 반환 줄 번호, 파라미터→반환 연결 여부, 직전 런타임 가드 조건식, 피호출 외부 함수 시그니처를 함께 전달한다.
3. **4대 한정 분류 과업(`task_kind`):**

| 규칙 ID | `task_kind` | 판정 과업 | 추론 모드 (`Opus-Distill Qwen3.6-35B-A3B Q4_K_M` 기본 / `gpt-oss-20b`·`Nanbeige4.3-3B` 폴백) | 출력 토큰 상한 | 에스컬레이션 조건 (Tier 4 편입) |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `RG-SLM-001` | `ERR_SWALLOW_VS_FALLBACK` | 의미론적 에러 삼킴 vs 정당한 기본값 폴백 | `--reasoning-format deepseek --reasoning-budget 1536` (`/v1/models` 기반 Harmony 자동 전환) | `4096` | `verdict == "VIOLATION"` && `confidence >= 0.78` |
| `RG-SLM-002` | `BORROW_EVASION_CLONE_OR_PARSE_VIOLATION` | 보로우 회피용 `.clone()` / `*_cloned()` 래퍼 호출 / `Parse, don't validate` 위반 vs 정당한 복제 | `--reasoning-format deepseek --reasoning-budget 1536` (`/v1/models` 기반 Harmony 자동 전환) | `4096` | `verdict == "VIOLATION"` && `confidence >= 0.78` |
| `RG-SLM-003` | `SEMANTIC_HOLLOW_STUB` | 형식적 파라미터 참조로 정적 Def-Use를 우회한 껍데기 스텁 여부 | `--reasoning-format deepseek --reasoning-budget 1536` (`/v1/models` 기반 Harmony 자동 전환) | `4096` | `verdict == "VIOLATION"` && `confidence >= 0.78` |
| `RG-SLM-004` | `UNSAFE_SAFETY_COMMENT_ALIGNMENT` | `[tcb]` `// SAFETY:` 주석 사전조건과 직전 가드 조건문의 논리 부합 여부 | `--reasoning-format deepseek --reasoning-budget 1536` (`/v1/models` 기반 Harmony 자동 전환) | `4096` | **Fail-Closed:** `verdict != "BENIGN"` \|\| `confidence < 0.85` |
| `RG-SLM-005` | `DIFF_LOGIC_AND_INVARIANT_SCOUT` | `git diff` 변경 함수(`-`/`+` 마커 + 1-hop `[LINKED_CONTEXT]` `owner_state`/`sibling_method`/`sibling_parity`/`callee_body`/`caller_site` + 충돌 제거 시그니처 + `[PAIRED_TESTS]`, 기본 최대 `120`줄 + 연결 `200`줄) 적대적 사이드이펙트·파급 스카우트 | `--reasoning-format deepseek --reasoning-budget 1536` (`/v1/models` 기반 Harmony 자동 전환) | `4096` | `(VIOLATION && confidence >= 0.70)` \|\| `(UNCERTAIN && confidence >= 0.75)` |
| `RG-SLM-006` | `TEST_ORACLE_QUALITY` | diff 변경 `#[test]` 본문 + 호출 프로덕션 타입의 공개 `prod_api` 목록 대상 약한/불완전 오라클(카운터·플래그 전용, 잘못된 id/경로, 복구 누락) 검출 | `--reasoning-format deepseek --reasoning-budget 1536` (`/v1/models` 기반 Harmony 자동 전환) | `4096` | `(VIOLATION && confidence >= 0.70)` \|\| `(UNCERTAIN && confidence >= 0.75)` |

4. **비용 역전(오탐 폭주) 및 6GB VRAM 보호 규칙:**
   - 샘플링 파라미터 고정: `temperature = 0.0`, `top_p = 1.0`, `seed = 42`, `repeat_penalty = 1.05` (`Qwen3.6` / `gpt-oss-20b` 반복 루프 방지). 무설정(Zero-Config) 접속 시에도 `GET /v1/models`의 `data[0].id`를 조회해 `gpt-oss` 여부를 자동 판별하며, `Qwen3.6`은 `--load-mode none --fit on --reasoning-format deepseek --reasoning-budget 1536`으로 기동한다.
   - 사이드이펙트 Fail-Closed 하한 & 컨텍스트 보존: `DiffLogicAndInvariantScout`에서 `sibling_parity` 비대칭(`BTreeMap`/`HashMap`/`HashSet`/`.extension(`/`.to_ascii_lowercase(`/`eq_ignore_ascii_case`) 또는 `owner_state`+`caller_site`+상태 변이+조기 반환/fallible 경로가 확인되면 SLM의 `BENIGN` 판정에도 `escalated = true` + `[HARNESS FAIL-CLOSED: ...]` 접두사로 프런티어 패킷에 강제 전달하며, 미에스컬레이션 `BusinessLogicReviewUnit`에도 `linked_context_refs` 좌표를 보존한다(토큰 예산 초과 시 스니펫 본문만 선제 제거).
   - 강제 JSON 출력: `response_format: json_schema` (`strict: true`) 우선 사용, Harmony + GBNF 충돌(HTTP 500 / 파싱 실패) 시 `json_object` + 엄격 클라이언트 스키마 검증으로 1회 자동 재시도.
   - 서버·요청 상한: `n_ctx = 16384` (설정 가능 `512..=524288`), `n_parallel = 1`, 입력 상한 `<= 6,144` 토큰 (`[LINKED_CONTEXT]` 저우선 스니펫 선축약으로 주 diff 본문 보존), `audit` 1회당 기본 상한 `max_slices_per_audit = 8` + `max_diff_scout_slices = 6` + `max_test_scout_slices = 2`.
   - 과업 1~3에서 `confidence < 0.78` 또는 `verdict == "UNCERTAIN"`인 모호 건은 프런티어 오탐 헛호출에 의한 비용 역전을 막기 위해 Tier 4 패킷으로 올리지 않고 로컬 감사 로그(`.rattle-gate/slm_audit.jsonl`)에만 기록한다.

### 9.2 프런티어 토큰 절감용 이중 출력 포맷 (Tier 4)

#### ① 인세션 즉시 반려 포맷 (Tier 0~2 위반 시)
코딩 에이전트의 기존 프롬프트 캐시를 깨지 않도록 부연 설명·ANSI 코드·마크다운 장식을 전면 배제한다.
- **통과 시 출력:** `OK\n` (`3 bytes`).
- **위반 시 출력:** 위반당 1~3줄 이내, 인과 우선순위 상위 최대 `10`건(`max_inline_diagnostics = 10`). 초과분 전체 로그는 `.rattle-gate/last_fail.log`에 저장하고 마지막 줄에 `... (+N more in .rattle-gate/last_fail.log)` 1줄만 추가한다.

```text
[RG-COH-004] src/order/checkout.rs:142:11: external branching on domain enum 'PaymentState' outside 'src/order/state.rs' | fix: delegate variant behavior to a method on 'impl PaymentState'
```

#### ② 프런티어 심판·최종 풀리뷰용 자기완결 패킷 (`FrontierReviewPacket`)
JSON 정식 출력(`.rattle-gate/frontier_packet.json`)과 1:1 동형 Markdown 렌더링(`.rattle-gate/frontier_packet.md`)을 제공한다. Markdown 렌더는 다음 6개 고정 절 순서를 유지하며 총량을 `[frontier_packet].max_packet_tokens` (기본 `12,000` 토큰) 이내로 제한한다.

1. `# Gate Attestation & Workspace Meta` (base/head OID, `trust.lock` 해시, Tier 0~2 통과 증명, 변이 사살률 `caught / total`)
2. `# Architecture & Mermaid Graph Diff Proof` (신규 레이어 간선, 검증된 `.mmd`, `Spec ∖ Code = ∅`, `Code ∖ Spec = ∅`)
3. `# Resolved External Signatures (ra_ap_hir)` (변경 슬라이스가 호출하는 외부 모듈 함수·트레이트·구조체·열거형 시그니처 사전 — `read_file`/`grep` 0회 보장)
4. `# Escalated Suspicious Slices (Tier 3)` (고신뢰 의심 또는 TCB Fail-Closed 슬라이스 + `[STATIC_FACTS]` + SLM 판정 근거)
5. `# Business Logic Review Units` (변경된 순수 비즈니스 함수 압축 diff/슬라이스 + 짝지어진 신규 테스트 단언문)
6. `# Explicit Frontier Review Questions` (정적·로컬 SLM이 판정하지 않은 `THREAT_MODEL` 이관 질의)

### 9.3 명시적 비목표 및 검출 한계 (`THREAT_MODEL`)

다음 4대 영역은 정적 분석(Tier 0~2)과 로컬 3B SLM(Tier 3)의 판정 범위 바깥임을 명시하며, `FrontierReviewPacket` 기반 **프런티어 LLM 1회 심층 리뷰 또는 인간 승인 영역**으로 넘긴다.

| 비목표 / 한계 항목 | 미검출 이유 | 이관 책임 |
| :--- | :--- | :--- |
| 비즈니스 도메인 수식 및 기획 의도 정답성 | 할인율 부호·세율·물리 계수 오기입과 동일 오해를 반영한 테스트는 구문·변이 테스트를 모두 통과함 | 프런티어 LLM 1회 리뷰 + 인간 도메인 승인 |
| 일반 루프·재귀 정지 문제(Halting) 및 분산 Liveness | `specs/*.mmd` 유한 상태 기계 외부의 동적 입력 의존 종료성·네트워크 파티션 합의 진행성은 결정 불가능 | 프런티어 리뷰 / 필요 시 Kani·TLA+ 외부 확장 |
| `[tcb]` 외부 C/C++/GPU 바이너리, 비-Rust 셰이더(`.wgsl`) 및 외부 DB 런타임 드리프트 | ArchGate는 Rust 소스 전용 게이트이며 `.wgsl` 색공간 파이프라인·링크된 바이너리 메모리 오염·외부 인프라 실제 스키마 상태는 정적 관측 불가 | 런타임 통합 검증·새니타이저(ASan/MSan)·시각 E2E 테스트 |
| 2+ 홉 간접 파급 및 타 크레이트 깊숙한 본문 구현 증명 | 로컬 SLM은 토큰 방화벽(`<= 6,144` tok) 유지를 위해 **1-hop `[LINKED_CONTEXT]`** (`owner_state`, `sibling_method`, `sibling_parity`, 같은 크레이트 `callee_body`, `caller_site`)와 `FrontierReviewPacket`의 피호출 *시그니처*만 포함하며, 2홉 이상 간접 본문은 미포함 | `RG-SLM-005`/`006` 에스컬레이션(`linked_context_refs`) 기반 프런티어 LLM 검증·수정 |
| 초기 신뢰 기판 오염 및 인간 승인권자 공모 | `trust-lock` 이전 이미 약화된 레거시 테스트 또는 잘못 승인된 `[[mutant_exceptions]]` | 인간 코드오너(CODEOWNERS) 감사 |

---

## 10. 데이터·설정 스키마 및 CLI 프로세스 인터페이스 규격

### 10.1 `rattle-gate.toml` 전체 스키마

```toml
schema_version = "1.0"

[workspace]
edition = "2024"
base_ref = "HEAD"
lock_file = ".rattle-gate/trust.lock"
fail_log = ".rattle-gate/last_fail.log"
slm_audit_log = ".rattle-gate/slm_audit.jsonl"
max_inline_diagnostics = 10
legacy_alias = "boundaries.toml"

[trust_boundary]
protected_globs = [
    "rattle-gate.toml",
    "clippy.toml",
    ".clippy.toml",
    ".cargo/config.toml",
    "rust-toolchain.toml",
    "rustfmt.toml",
    "deny.toml",
    "specs/**/*.mmd",
]
lock_cargo_lints = true
lock_existing_tests = true
reject_env_rustflags_relaxation = true

[clippy_force]
cognitive_complexity_max = 15
fn_lines_max = 80
fn_args_max = 5
fn_bool_params_max = 2
struct_bool_fields_max = 2
allow_unwrap_in_tests = true
allow_expect_in_tests = true
allow_panic_in_tests = true
allow_indexing_slicing_in_tests = true
extra_forbid = []

[[layers]]
name = "domain"
crates = ["core-domain"]
modules = ["domain"]
allow_depends_on = []
forbid_crates = ["tokio", "reqwest", "sqlx", "clap"]
allow_intra_layer = true
role = "domain"

[[layers]]
name = "application"
crates = ["app-service"]
modules = ["service"]
allow_depends_on = ["domain"]
forbid_crates = ["clap"]
allow_intra_layer = false
role = "application"

[[layers]]
name = "ingress_dto"
crates = ["app-wire"]
modules = ["wire"]
allow_depends_on = ["domain"]
forbid_crates = []
allow_intra_layer = false
role = "ingress_parser"

[[layers]]
name = "infra_shell"
crates = ["app-cli", "app-storage"]
modules = ["cli", "storage"]
allow_depends_on = ["domain", "application", "ingress_dto"]
forbid_crates = []
allow_intra_layer = true
role = "app_shell"

[tcb]
allowed_crates = ["ffi-leaf"]
allowed_modules = ["infra_shell::simd_kernel"]
init_modules = ["infra_shell::bootstrap"]
require_safety_comment = true
min_safety_comment_chars = 16
single_unsafe_op_per_block = true
allowed_expect_lints = ["clippy::cast_ptr_alignment", "clippy::ptr_as_ptr"]
min_expect_reason_chars = 16

[cohesion]
banned_module_names = ["utils", "helpers", "common", "types", "misc", "manager", "shared", "mod"]
max_prod_loc = 800
max_total_loc = 1100
max_nesting_depth = 4
max_module_fan_out = 12
composition_root_max_prod_loc = 800
composition_root_max_fan_out = 18
max_tramp_pass_depth = 1
data_clump_min_fields = 3
data_clump_min_occurrences = 3
composition_roots = ["src/cli/dispatch.rs"]
public_value_structs = ["SpanRange", "Point2D"]
open_enums = ["WireFrame", "AstExpr"]

[rust_antipatterns]
max_capacity_hint_literal = 64
max_god_mutex_fields = 3
max_generic_fn_loc = 40
max_generic_fn_stmts = 35
max_thin_generic_wrapper_loc = 8
allowed_deref_types = ["TenantId"]
allowed_refcell_modules = []

[reward_hacking]
min_cross_match_str_len = 4
benign_result_fallbacks = ["std::env::var"]
compile_fail_harnesses = ["tests/compile_fail.rs"]

[mutation]
enabled_in_audit = true
timeout_multiplier = 3.0
flag_redundant_zero_kill_tests = true

[[mutant_exceptions]]
file = "src/domain/order.rs"
function = "Order::reserve_capacity_hint"
replacement = "()"
reason = "Preallocation capacity hint affects buffer reserve only, not observable return state."

[mermaid]
spec_dir = "specs"
require_locked_hash = true
max_new_cross_edges = 6
max_node_degree_delta = 4

[slm_sidecar]
endpoint = "http://127.0.0.1:8091/v1/chat/completions"
model = "nanbeige4.3-3b-q4_k_m"
# models_dir = "models" # optional override; defaults to ARCHGATE_MODELS_DIR -> <root>/models -> ~/.archgate/models -> ArchGate build dir
chat_template_kwargs = { enable_thinking = false }
tcb_enable_thinking = true
reasoning_budget = 384
timeout_ms = 8000
tcb_timeout_ms = 30000
max_slices_per_audit = 8
min_slice_lines = 40
max_slice_lines = 80
context_size = 8192
max_input_tokens = 6144
max_completion_tokens = 256
tcb_max_completion_tokens = 768
temperature = 0.0
top_p = 1.0
repeat_penalty = 1.05
seed = 42
escalation_confidence_threshold = 0.78
tcb_soundness_confidence_min = 0.85

[frontier_packet]
max_packet_tokens = 12000
include_callee_signatures = true
include_mermaid_diff = true
output_formats = ["json", "markdown"]
```

#### 기존 `boundaries.toml` → `rattle-gate.toml` 결정론적 매핑 표

| 기존 `boundaries.toml` 키 | `rattle-gate.toml` 매핑 키 | 변환 규칙 |
| :--- | :--- | :--- |
| `[[zones]]` | `[[layers]]` | 1:1 이동 |
| `zones.allow_intra_zone` | `layers.allow_intra_layer` | 동일 불리언 값 유지 |
| `zones.profile = "domain_model"` | `layers.role = "domain"` | `application` → `"application"`, `app_shell` → `"app_shell"` |
| `zones.allow_unsafe = true` | `[tcb].allowed_crates` / `[tcb].allowed_modules` | 해당 구역의 크레이트·모듈 목록 합산 |
| `allow_mod_rs = false` | `[cohesion].banned_module_names` 내 `"mod"` | `allow_mod_rs = true`일 때만 `"mod"` 제외 |
| `[[waivers]]` | 폐지 (Tier 0~2 하드 게이트 면제 불가) | 등가 변이만 `[[mutant_exceptions]]`, DTO/값 타입은 `[cohesion]` 명시 목록으로 이관 |

### 10.2 `SlmTriageRequest` / `SlmTriageResponse` 통신 JSON 스키마 및 예시

#### JSON Schema

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$defs": {
    "SlmTriageRequest": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "schema_version",
        "request_id",
        "task_kind",
        "candidate_rule_id",
        "static_facts",
        "code_slice"
      ],
      "properties": {
        "schema_version": { "const": "1.0" },
        "request_id": { "type": "string", "minLength": 1 },
        "task_kind": {
          "type": "string",
          "enum": [
            "ERR_SWALLOW_VS_FALLBACK",
            "BORROW_EVASION_CLONE_OR_PARSE_VIOLATION",
            "SEMANTIC_HOLLOW_STUB",
            "UNSAFE_SAFETY_COMMENT_ALIGNMENT"
          ]
        },
        "candidate_rule_id": { "type": "string", "pattern": "^RG-[A-Z]+-[0-9]{3}$" },
        "static_facts": {
          "type": "object",
          "additionalProperties": false,
          "required": [
            "enclosing_fn",
            "layer_role",
            "fn_signature",
            "mutated_places",
            "early_return_lines",
            "param_to_return_connected",
            "preceding_guards",
            "callee_signatures"
          ],
          "properties": {
            "enclosing_fn": { "type": "string" },
            "layer_role": { "type": "string" },
            "fn_signature": { "type": "string" },
            "mutated_places": { "type": "array", "items": { "type": "string" } },
            "early_return_lines": { "type": "array", "items": { "type": "integer", "minimum": 1 } },
            "param_to_return_connected": { "type": "boolean" },
            "preceding_guards": { "type": "array", "items": { "type": "string" } },
            "callee_signatures": { "type": "array", "items": { "type": "string" } }
          }
        },
        "code_slice": {
          "type": "object",
          "additionalProperties": false,
          "required": ["file", "start_line", "end_line", "line_count", "numbered_code"],
          "properties": {
            "file": { "type": "string" },
            "start_line": { "type": "integer", "minimum": 1 },
            "end_line": { "type": "integer", "minimum": 1 },
            "line_count": { "type": "integer", "minimum": 1, "maximum": 80 },
            "numbered_code": { "type": "string" }
          }
        }
      }
    },
    "SlmTriageResponse": {
      "type": "object",
      "additionalProperties": false,
      "required": ["request_id", "task_kind", "cited_lines", "rationale", "verdict", "confidence"],
      "properties": {
        "request_id": { "type": "string", "minLength": 1 },
        "task_kind": {
          "type": "string",
          "enum": [
            "ERR_SWALLOW_VS_FALLBACK",
            "BORROW_EVASION_CLONE_OR_PARSE_VIOLATION",
            "SEMANTIC_HOLLOW_STUB",
            "UNSAFE_SAFETY_COMMENT_ALIGNMENT"
          ]
        },
        "cited_lines": {
          "type": "array",
          "items": { "type": "integer", "minimum": 1 },
          "maxItems": 6
        },
        "rationale": { "type": "string", "maxLength": 560 },
        "verdict": {
          "type": "string",
          "enum": ["VIOLATION", "BENIGN", "UNCERTAIN"]
        },
        "confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 }
      }
    }
  }
}
```

#### 실전 요청·응답 페이로드 예시

```json
{
  "request": {
    "schema_version": "1.0",
    "request_id": "triage-0004",
    "task_kind": "UNSAFE_SAFETY_COMMENT_ALIGNMENT",
    "candidate_rule_id": "RG-SLM-004",
    "static_facts": {
      "enclosing_fn": "simd_kernel::load_pair_unchecked",
      "layer_role": "app_shell",
      "fn_signature": "pub(super) fn load_pair_unchecked(buf: &[u8], idx: usize) -> Option<u16>",
      "mutated_places": [],
      "early_return_lines": [42],
      "param_to_return_connected": true,
      "preceding_guards": ["if idx >= buf.len() { return None; }"],
      "callee_signatures": ["core::ptr::read_unaligned<T>(src: *const T) -> T"]
    },
    "code_slice": {
      "file": "src/simd_kernel.rs",
      "start_line": 40,
      "end_line": 48,
      "line_count": 9,
      "numbered_code": "40: pub(super) fn load_pair_unchecked(buf: &[u8], idx: usize) -> Option<u16> {\n41:     if idx >= buf.len() {\n42:         return None;\n43:     }\n44:     let ptr = buf.as_ptr().wrapping_add(idx).cast::<u16>();\n45:     // SAFETY: idx was checked to be in-bounds of buf above.\n46:     let val = unsafe { core::ptr::read_unaligned(ptr) };\n47:     Some(val)\n48: }"
    }
  },
  "response": {
    "request_id": "triage-0004",
    "task_kind": "UNSAFE_SAFETY_COMMENT_ALIGNMENT",
    "cited_lines": [41, 44, 46],
    "rationale": "Guard checks idx < buf.len(), but reading u16 requires idx + 2 <= buf.len() (1-byte out-of-bounds read).",
    "verdict": "VIOLATION",
    "confidence": 0.94
  }
}
```

### 10.3 `FrontierReviewPacket` 프런티어 전달용 압축 패킷 JSON 스키마

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": [
    "schema_version",
    "workspace_meta",
    "gate_attestation",
    "architecture_and_mermaid_summary",
    "resolved_signatures",
    "escalated_suspicious_slices",
    "business_logic_review_units",
    "explicit_review_questions"
  ],
  "properties": {
    "schema_version": { "const": "1.0" },
    "workspace_meta": {
      "type": "object",
      "additionalProperties": false,
      "required": ["base_oid", "head_oid", "trust_lock_sha256", "touched_files", "estimated_tokens"],
      "properties": {
        "base_oid": { "type": "string" },
        "head_oid": { "type": "string" },
        "trust_lock_sha256": { "type": "string" },
        "touched_files": { "type": "array", "items": { "type": "string" } },
        "estimated_tokens": { "type": "integer", "minimum": 0, "maximum": 12000 }
      }
    },
    "gate_attestation": {
      "type": "object",
      "additionalProperties": false,
      "required": ["tier0_trust", "tier1_clippy_forbid", "tier2_static", "slm_status", "mutation_summary"],
      "properties": {
        "tier0_trust": { "const": "PASSED" },
        "tier1_clippy_forbid": { "const": "PASSED" },
        "tier2_static": { "const": "PASSED" },
        "slm_status": { "type": "string", "enum": ["DISABLED", "PASSED", "DEGRADED", "ESCALATED"] },
        "mutation_summary": {
          "type": "object",
          "additionalProperties": false,
          "required": ["total_mutants", "caught", "excepted", "survived", "redundant_new_tests"],
          "properties": {
            "total_mutants": { "type": "integer", "minimum": 0 },
            "caught": { "type": "integer", "minimum": 0 },
            "excepted": { "type": "integer", "minimum": 0 },
            "survived": { "const": 0 },
            "redundant_new_tests": { "const": 0 }
          }
        }
      }
    },
    "architecture_and_mermaid_summary": {
      "type": "object",
      "additionalProperties": false,
      "required": ["layer_edges_added", "mermaid_specs_checked", "spec_minus_code", "code_minus_spec"],
      "properties": {
        "layer_edges_added": { "type": "array", "items": { "type": "string" } },
        "mermaid_specs_checked": { "type": "array", "items": { "type": "string" } },
        "spec_minus_code": { "type": "array", "items": { "type": "string" }, "maxItems": 0 },
        "code_minus_spec": { "type": "array", "items": { "type": "string" }, "maxItems": 0 }
      }
    },
    "resolved_signatures": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["symbol_path", "defined_at", "rendered_signature"],
        "properties": {
          "symbol_path": { "type": "string" },
          "defined_at": { "type": "string" },
          "rendered_signature": { "type": "string" }
        }
      }
    },
    "escalated_suspicious_slices": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["request_id", "task_kind", "slm_verdict", "slm_confidence", "slm_rationale", "static_facts", "code_slice"],
        "properties": {
          "request_id": { "type": "string" },
          "task_kind": { "type": "string" },
          "slm_verdict": { "type": "string" },
          "slm_confidence": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
          "slm_rationale": { "type": "string" },
          "static_facts": { "type": "object" },
          "code_slice": { "type": "object" }
        }
      }
    },
    "business_logic_review_units": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["symbol_path", "file_range", "static_facts", "unified_diff_or_slice", "paired_test_assertions"],
        "properties": {
          "symbol_path": { "type": "string" },
          "file_range": { "type": "string" },
          "static_facts": { "type": "object" },
          "unified_diff_or_slice": { "type": "string" },
          "paired_test_assertions": { "type": "array", "items": { "type": "string" } }
        }
      }
    },
    "explicit_review_questions": {
      "type": "array",
      "items": { "type": "string" }
    }
  }
}
```

### 10.4 CLI 서브커맨드 규격 및 종료 코드(Exit Code) 매트릭스

| 서브커맨드 | 실행 시점 / 목적 | 실행 게이트 범위 | 외부 도구 / 사이드카 |
| :--- | :--- | :--- | :--- |
| `rattle-gate check [--diff \| --staged \| --full] [--fast-ast-only] [--hook-exit-code <N>] [--stateless]` | 실시간 에이전트 편집·명령 훅용 초고속 정적 검사 | Tier 0 + Tier 1 (`--fast-ast-only` 시 생략) + Tier 2-A/B/C(정적) + Tier 2-D Graph Diff | `cargo clippy` (생략 가능), SLM 미실행, `cargo-mutants` 미실행 |
| `rattle-gate spec-lock [specs/*.mmd]` | 기능 구현 착수 전 Mermaid 구조도 Pre-Lock 검증 및 해시 봉인 | `RG-MMD-001`..`004` 검증 후 `.rattle-gate/trust.lock` 갱신 및 읽기 전용 잠금 | 없음 |
| `rattle-gate audit [--base-ref <REV>] [--with-local-slm] [--require-slm] [--fail-on-escalation] [--emit-packet <DIR>] [--format compact\|json\|markdown]` | 커밋·PR·프런티어 리뷰 직전 통합 심층 감사 및 패킷 생성 | Tier 0 + Tier 1 + Tier 2 전수 + `RG-TEST-004` + 선택적 Tier 3 + Tier 4 패킷 출력 | `cargo clippy` + `cargo-mutants --in-diff` + 선택적 `llama-server.exe` |
| `rattle-gate trust-lock [--approve-test-removal <file::fn>]` | 인간 운영자 전용 신뢰 기판 SHA-256 재봉인 | 에이전트 환경 변수·비-TTY 감지 시 즉시 거부; 보호 파일 및 기준 테스트 AST 해시 재봉인 | 없음 |

#### 종료 코드 체계

| Exit Code | 명칭 | 의미 및 호출자 동작 계약 |
| :---: | :--- | :--- |
| `0` | `PASS` | 활성화된 모든 게이트 통과 (`OK\n` 출력; `audit` 시 패킷 정상 발행) |
| `2` | `HOOK_BLOCK` | `--hook-exit-code 2` 지정 시 에이전트 훅 호환 차단 코드 매핑 |
| `10` | `TRUST_VIOLATION` | Tier 0 위반(`RG-TRUST-*`): 설정·잠금 명세·기존 테스트 변조 또는 린트 우회 속성 |
| `11` | `CLIPPY_FORBID` | Tier 1 위반(`RG-CLIPPY-*`): 강제 주입 `-F` `rustc`/`Clippy` 금지 린트 위반 |
| `12` | `ARCH_OR_ANTIPATTERN` | Tier 2-A / 2-B 위반(`RG-DAG-*`, `RG-TCB-*`, `RG-COH-*`, `RG-RUST-*`) |
| `13` | `HACK_OR_WEAK_TEST` | Tier 2-C 정적 위반(`RG-HACK-*`, `RG-TEST-001`..`003`) |
| `14` | `MUTATION_FAILURE` | Tier 2-C 변이 위반(`RG-TEST-004`): 생존 변이 또는 고유 사살 `0` 잉여 테스트 |
| `15` | `MERMAID_MISMATCH` | Tier 2-D 위반(`RG-MMD-*`): Pre-Lock 그래프 결함 또는 `Spec ↔ Code` 차집합 불일치 |
| `16` | `SLM_ESCALATION` | Tier 0~2 통과 후 Tier 3 고신뢰 의심 또는 TCB Fail-Closed 에스컬레이션 발행(`--fail-on-escalation` 시) |
| `64` | `CONFIG_OR_CLI_ERROR` | 잘못된 CLI 인자, `rattle-gate.toml` 스키마 오류, 비-루프백 사이드카 URL |
| `65` | `TOOL_MISSING` | 필수 외부 바이너리(`cargo`, `clippy`, `cargo-mutants`) 또는 확장 분석기 응답 불가 |
| `66` | `SLM_UNREACHABLE` | `--require-slm` 모드에서 로컬 SLM 서버 연결 실패·타임아웃·스키마 불일치 |

---

## 11. 호스트 PC 실측 사양 기준 로컬 SLM 선정 및 런타임 규격

### 11.1 실측 하드웨어 기준선 및 VRAM 예산

| 자원 | 실측 사양 | 설계 제약 |
| :--- | :--- | :--- |
| CPU | `AMD Ryzen 5 5600H` (`6C / 12T`, Zen 3, AVX2) | `audit` 시 `rustc`/`ra_ap_hir`/`cargo-mutants`가 CPU 전 코어와 메모리 버스를 점유하므로 SLM 추론의 CPU DDR4 오프로딩 배제 |
| System RAM | `31.35 GB` Usable DDR4 | 정적 컴파일·변이 테스트·Cargo 증분 캐시 전용 |
| GPU | `NVIDIA GeForce RTX 3060 Laptop GPU` (`6,144 MiB` GDDR6, 드라이버 `610.91`, CC `8.6`) | 전 레이어 GPU 상주(`-ngl 99`) 강제 |
| 실가용 여유 VRAM | `4,640 MiB` (`4.53 GiB`, Windows WDDM + IDE 구동 중 실측) | WDDM PCIe 공유 메모리 스필오버 방지 안전 상한 `<= 3,200 MiB` (`~3.12 GiB`) |

### 11.2 현행 주력 모델(`Qwen4-35B-A3B`) 및 저메모리 폴백(`Nanbeige4.3-3B`)

- **현행 자동 선택 주력 (`models/start-qwen4-opencode.ps1`):** `qwen4-opencode/Qwen4-35B-A3B-UD-Q3_K_XL-00001-of-00002.gguf` (+ shard 2 + 선택적 `opencode` F16 LoRA). `--load-mode mmap --lazy-mode on --fit on --fit-target 1024 --fit-ctx 8192`, `reasoning_effort = "xhigh"`, `context_size = 16384`, `reasoning_budget = 3072`, `max_completion_tokens = 4096`. `RG-SLM-001..004` 고정 과업뿐 아니라 `RG-SLM-005`(`max_diff_scout_slices = 6`, `diff_scout_max_lines = 120`, `diff_scout_confidence_threshold = 0.70`) diff 의심 스카우트를 수행하며, `report --with-local-slm`도 `HEAD` 대비 실제 git diff를 우선 투입한다.
- **6GB VRAM / 저RAM 폴백 (`models/start-sidecar.ps1`):** `Nanbeige4.3-3B-Q4_K_M.gguf` (`-ngl 99`, 전 레이어 6GB VRAM 상주). `qwen4-opencode` 자산이 없을 때 자동 선택된다.
- **명시적 범위 한계:** 비-Rust 자산(`.wgsl` 셰이더 등)은 분석 대상이 아니며, 타 크레이트 피호출 본문은 토큰 방화벽 유지를 위해 패킷에 싣지 않는다(시그니처 수준 의심 지목까지만 수행하고 본문 검증·수정은 프런티어 LLM으로 이관).

### 11.3 타 후보군 정량 비교 및 배제 근거

| 후보 모델 (아키텍처) | `Q4_K_M` 가중치 | `n_ctx=2048` 총 VRAM | `thinking_off` 지원 | 선정 / 배제 판정 및 기술적 근거 |
| :--- | :---: | :---: | :---: | :--- |
| **`Nanbeige4.3-3B`** (Looped Full-Attention, Apache-2.0) | `~2.45 ~ 2.75 GiB` | `~2.95 ~ 3.20 GiB` | 지원 (`enable_thinking: false`) | **단독 주력 선정.** Full Attention + 반복 연산 깊이, LiveCodeBench v6 `~80.15%` 및 SWE-bench Pro `~67.85%`로 Rust 심볼·가드 대조 최상위. |
| `NVIDIA-Nemotron-3-Nano-4B` (Hybrid Mamba-2 + Attention) | `~2.55 ~ 2.80 GiB` | `~2.85 ~ 3.05 GiB` | 지원 (프롬프트 제어) | **주력 제외.** Mamba-2 SSM 상태 압축으로 인해 정확한 토큰 매칭(시그니처↔변수↔가드)이 불리하며 LiveCodeBench v6 `~50.0% ~ 51.8%`로 코딩 격차 큼. |
| `VibeThinker-3B` (Dense Qwen2.5-Coder-3B RL, MIT) | `~2.00 GiB` | `~2.60 GiB` (+ CoT 증가) | 미지원 | **배제.** 권장 설정(`temperature=1.0`, `8K~40K+` 장문 `<think>`) 의존으로 `enable_thinking: false` + `256`토큰 GBNF JSON 계약 및 지연 예산과 정면 충돌. |
| JetBrains `Mellum-4B` / `Mellum-4b-sft-rust` (Dense FIM) | `~2.50 GiB` | `~3.00 GiB` | 해당 없음 (FIM 전용) | **배제.** `<fim_prefix>/<fim_middle>` 코드 자동완성 전용 모델로 지시문 기반 JSON 스키마 감사 판정 불가. |
| JetBrains `Mellum2.1-12B-A2.5B-Instruct` (MoE 12.1B/2.5B) | `~8.10 GiB` (`Q3_K_S`: `~6.0 GiB`) | **`> 6.0 GiB` (초과)** | 지원 (Instruct 전용) | **배제.** 전체 `12.1B` 가중치 상주 필요로 6GB VRAM 초과; DDR4 RAM 오프로딩 시 `rustc`/`ra_ap_hir`/`cargo-mutants`와 Ryzen 5 5600H 메모리 대역폭 경합 유발. |
| `Qwen2.5-Coder-3B-Instruct` (`Q5_K_M`, Dense) | `~2.18 GiB` | `~2.65 GiB` | 기본 Non-Thinking | **참고 폴백.** 구형 GGUF 런타임 호환성 비상 대체용(`Nanbeige4.3-3B` 템플릿 미지원 빌드에 한함). |

### 11.4 Windows 네이티브 `llama-server.exe` 확정 실행 규격

로컬 프로비저닝 아티팩트(Git 제외 `/models/`, 읽기 전용 잠금):
- 모델: `models\Nanbeige4.3-3B-Q4_K_M.gguf` (`2,793,675,360` bytes, 공식 `Nanbeige/Nanbeige4.3-3B-GGUF`, SHA-256 `13e6af49c47760a4f05cb438ca6d0828ff351f937e9f3fd78ae87a54b23c67d8`)
- 런타임: `models\llama-cpp\llama-server.exe` (`ggml-org/llama.cpp` `b13710` `win-cuda-12.4-x64` + CUDA 12.4 런타임 DLL 33종, `llama-server.exe` SHA-256 `0fbfe1fb2105d3f107f1161128eeb7b600b9d0490279aed491da62d3773dd475`)
- 검증된 기동 스크립트: `models\start-sidecar.ps1` (실측 VRAM 증분 `+2,589 MiB`, 잔여 `1,943 MiB`, 콜드 로드 `2.93s`)

```powershell
& "models\llama-cpp\llama-server.exe" `
  -m "models\Nanbeige4.3-3B-Q4_K_M.gguf" `
  --alias nanbeige4.3-3b-q4_k_m `
  --host 127.0.0.1 --port 8091 `
  --jinja --reasoning-format deepseek --reasoning-budget 384 `
  -ngl 99 -c 8192 -np 1 -t 6 -fa on `
  -ctk q8_0 -ctv q8_0 `
  --temp 0 --top-p 1.0 --seed 42
```

- `--jinja`: `Nanbeige4.3-3B` 내장 채팅 템플릿의 `chat_template_kwargs.enable_thinking` 토글을 활성화하기 위한 **필수 플래그**.
- `--reasoning-format deepseek`: 추론 태그 분리 파싱 호환 플래그.
- `--reasoning-budget 384`: `<think>` 추론 토큰 상한(`rattle-gate.toml`의 `reasoning_budget`, 기본 `384`, `-1..=65536` 허용)을 제한하여 `tcb_max_completion_tokens = 768` 내에서 JSON 본문 절단·폴백을 방지.
- `--host 127.0.0.1`: 외부 인터페이스 바인딩 금지(루프백 보안 불변식).
- `-ngl 99 -c 8192 -np 1 -fa on -ctk q8_0 -ctv q8_0`: 전 레이어 RTX 3060 VRAM 상주, 단일 슬롯 고정, 기본 8K 컨텍스트(`rattle-gate.toml`의 `context_size`로 `512..=524288` 조정 가능), 네이티브 CUDA FlashAttention 벡터 커널(`llama.cpp b13710`에서 `q5_1`은 `f16` 폴백 경고를 발생시키므로 `q8_0` 채택).
- 자동 관리 사이드카 세션: `review --with-local-slm` 실행 시 `/health`가 미응답이고 `models/llama-cpp/llama-server.exe` + `models/Nanbeige4.3-3B-Q4_K_M.gguf`가 존재하면 SHA-256 검증 후 `stderr` 리슨 시그널(`mpsc::sync_channel`, 무폴링)로 기동하고 종료 시 `Drop`으로 즉시 회수한다.
- 헬스체크 프로브: `rattle-gate audit --with-local-slm`은 요청 전 `GET http://127.0.0.1:8091/health`를 `450ms` (`HEALTH_PROBE_TIMEOUT_MS`) 이내에 확인하고 HTTP `200` 이외 응답 시 미구동 규약(2.3절)을 적용한다.
