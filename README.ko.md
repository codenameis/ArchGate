# ArchGate

[![CI](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml/badge.svg)](https://github.com/codenameis/ArchGate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/codenameis/ArchGate)](https://github.com/codenameis/ArchGate/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#자체-아키텍처-보안-위협-모델-및-라이선스)

[English](README.md) | **한국어**

**결정론적 Rust Edition 2024 아키텍처 하네스, 신뢰 경계 게이트, 독립 리뷰 리포터, 문맥 슬라이서이며 선택적 루프백 LLM 트리아지 사이드카를 지원합니다.**

ArchGate는 저장소 무결성, 컴파일러 린트, 단방향 계층 DAG, 공개 API / 에러 타입 누수 규칙, 회피 방지 AST 검사, 선택적 Mermaid 설계 정합성 검사를 단일 네이티브 Rust 바이너리로 집행합니다. 모든 결정론적 게이트는 네트워크와 언어 모델 없이 단독으로 실행됩니다. 선택적 의미 트리아지(`--with-local-slm` / `--require-slm`)는 명시적으로 요청했을 때만 루프백 OpenAI 호환 `llama-server` 엔드포인트와 통신하며, 계층이나 Mermaid 경계는 절대 LLM이 판단하지 않습니다.

- **에디션:** Rust 2024 (`rustc >= 1.100.1`)
- **버전:** `0.2.0`
- **런타임:** 결정론적 정적 코어, 선택적 루프백 `llama.cpp` 사이드카, `build.rs` 0건
- **라이선스:** `MIT OR Apache-2.0`

---

## 핵심 설계 원칙

정적 검사, 로컬 트리아지, 프런티어/사람 리뷰는 각자 엄격히 분리된 역할만 담당합니다.

- **하드 차단 (`Error`, 결정론적):** 계층 DAG 및 구역 내 규칙(`ARCH-001`), 모듈/크레이트 순환(`ARCH-002`, `RG-DAG-002`), 공개 API 및 `*Error` 타입 누수(`ARCH-LEAK-001` / `RG-LEAK-001`), `unsafe`/TCB 격리, 신뢰 잠금 해시(`boundaries.toml` 및 `rattle-gate.toml` 자체 면제 방지 보호), 만료된 면제(`WAIVER-EXPIRED`), 강제 Clippy 및 보상 해킹 방지 규칙.
- **조치 가능한 정적 경고 (`Warning`, 결정론적):** `FrontierReviewPacket`에 실어 프런티어/사람에게 전달하는 고신호 구조적 경고이며, `--fail-on-arch-warn` 옵트인 시 exit `12`로 차단됩니다. 대상은 직접 통과 래퍼(`ARCH-WARN-PASSTHROUGH`), 공개 경계의 `Arc<Mutex<T>>` / `Arc<RwLock<T>>`(`ARCH-WARN-BOUNDARY-SYNC`), 공개 경계의 `Box<dyn Trait>`(`ARCH-WARN-BOUNDARY-DYN`), `boundaries.toml`과 `deny.toml` `[bans].deny` 간 불일치(`ARCH-DENY-SYNC`)입니다.
- **결정 잠금 (`approved_governance`):** 사람이 승인한 `boundaries.toml`의 `[[decisions]]`와 활성 `[[waivers]]`를 `FrontierReviewPacket`에 함께 포함하여, 반복 적대적 리뷰에서 이미 합의된 경계 트레이드오프를 다시 지적하는 핑퐁을 방지합니다.
- **선택적 로컬 LLM 트리아지 (Tier 3, 옵트인):** 컴파일러가 추출한 `[STATIC_FACTS]`를 붙인 40~80줄 단일 함수 슬라이스(에러 삼킴, 빌림 회피 `.clone()`, 속 빈 스텁, `// SAFETY:` 정합성)로만 제한됩니다. 계층이나 아키텍처 경계는 절대 판단하지 않습니다.

---

## 파이프라인 아키텍처

```mermaid
flowchart LR
    Diff["워크스페이스 diff / 전체 저장소"] --> T0["Tier 0: 신뢰 잠금<br/>RG-TRUST-001..004<br/>(exit 10)"]
    T0 --> T1["Tier 1: 강제 Clippy<br/>RG-CLIPPY-001..008<br/>(exit 11)"]
    T1 --> T2["Tier 2-A/B/C/D: 정적 그래프<br/>DAG, LEAK, TCB, COH, RUST, HACK, TEST, MMD<br/>(exit 12 / 13 / 15)"]
    T2 -->|위반| Reject["즉시 반려<br/>1~3줄, 최대 10건 + last_fail.log"]
    T2 -->|통과| Gov["거버넌스 및 경고 게이트<br/>WAIVER-EXPIRED (exit 12)<br/>ARCH-WARN-* / ARCH-DENY-SYNC"]
    Gov -->|"--fail-on-arch-warn 및 경고 > 0"| WarnFail["Fail-Fast 패킷 / Exit 12<br/>(SLM 및 mutants 생략)"]
    Gov -->|통과, 결정론 모드| Pass["OK / 선택적 Mutants (exit 14)"]
    Gov -->|통과, --with-local-slm| T3["Tier 3: 선택적 로컬 LLM<br/>RG-SLM-001..004, 40~80줄 슬라이스<br/>루프백 127.0.0.1:8091"]
    T3 -->|에스컬레이션 또는 TCB Fail-Closed| Packet["Tier 4: FrontierReviewPacket<br/>경고 + 승인 거버넌스 + 슬라이스<br/>(JSON + MD, <= 12,000 tok)"]
    T3 -->|전건 정상| Pass
```

- **Fail-fast 순서:** Tier 0 실패는 Clippy나 AST 분석 전에 멈추며, 만료된 면제(`WAIVER-EXPIRED`)와 `--fail-on-arch-warn`은 느린 SLM 트리아지나 `cargo-mutants` 전에 멈춥니다.
- **조용한 강등 금지:** `WAIVER-EXPIRED`는 `--fail-on-arch-warn` 여부와 무관하게 항상 `Severity::Error` (`review`에서 `exit 12`)로 처리됩니다.
- **자체 면제 방지 보호:** `boundaries.toml`은 `rattle-gate.toml`, `clippy.toml`, `deny.toml`, `rustfmt.toml`, `rust-toolchain.toml`, `.cargo/config.toml`, `specs/**/*.mmd`와 함께 `default_protected_globs()`에 포함됩니다.

---

## 어떤 검사를 더 잘하는가 (도구 비교)

| 감사 기준 | `rustc + clippy` | `cargo-deny` | 순수 적대적 LLM 풀리뷰 | ArchGate (정적 + `FrontierReviewPacket`) |
| :--- | :---: | :---: | :---: | :---: |
| **단일 크레이트 모듈 DAG (`PatStruct` / `PatTupleStruct` FQN 포함)** | 불가 | 불가 (크레이트 단위만) | 확률적 | **결정론적 (`ARCH-001` / `RG-DAG-001`)** |
| **전이 크레이트 금지 + 설정 드리프트 동기화** | 불가 | 가능 (금지 규칙만) | 확률적 | **결정론적 (`cargo-deny` + `ARCH-DENY-SYNC`, 버전 고정 드리프트 거부)** |
| **공개 API 및 `*Error` 타입 누수 (모듈 스코프 `use` 별칭 해석)** | 불가 | 불가 | 재현율 높음, 토큰 비용 과다 | **결정론적 (`ARCH-LEAK-001` / `RG-LEAK-001`, 자식 섀도잉 오탐 0)** |
| **모듈/크레이트 SCC 순환 의존** | 일부 (크레이트 단위만) | 불가 | 확률적 | **결정론적 (`ARCH-002` / `RG-DAG-002`, `tarjan_scc`)** |
| **구조적 스멜 (금지 파일명, 통과 래퍼, 공개 `Arc<Mutex>` / `Box<dyn>`)** | 일부 (`too_many_arguments` 등) | 불가 | 가능하나 재실행 시 편차 큼 | **결정론적 (`RG-COH-001..005`, `ARCH-WARN-*`, `--fail-on-arch-warn` 옵트인)** |
| **보상 해킹 방지 및 신뢰 잠금 (`#[allow]`, 테스트 삭제, 스텁, 약한 `.is_ok()`)** | 일부 (허용 차단 시에만) | 불가 | 검출 가능하나 반복 비용 큼 | **결정론적 (Tier 0 `RG-TRUST-001..004` + Tier 2-C `RG-HACK`/`RG-TEST` + `trust-lock`)** |
| **승인된 트레이드오프 재지적(핑퐁) 방지** | 불가 | 불가 | 약함 (합의된 결정 재지적) | **결정론적 (`approved_governance`에 `[[decisions]]`·활성 `[[waivers]]` 삽입)** |
| **감사 1회당 전체 저장소 토큰 비용** | 낮음 (원본 JSON 노이즈 큼) | 낮음 | 매우 높음 (본 저장소 `~555,614` 추정 tok) | **정적 통과 시 거의 0 (`1~42` 추정 tok), 패킷 상한 `<= 12,000` tok** |
| **의미론적 잔여 영역 (시간적 분해, 오계산 수식 + 짝맞춤 오테스트)** | 불가 | 불가 | **강점** | **`FrontierReviewPacket`으로 명시적 이관 (정적 `0/2`, 하이브리드 리뷰 필수)** |

---

## 실측 토큰 절감률 (순수 적대적 풀리뷰 대비)

커밋 `34858d8` 시점 본 저장소에서 `--stateless`로 실측한 결과입니다(`src/`: **`168`개 `.rs` 파일 / `55,768` LOC / `1,830,509` B**, `tests/`: **`18`개 `.rs` 파일 / `10,816` LOC**, 합계 `src/` + `tests/`: **`186`개 `.rs` 파일 / `66,584` LOC / `2,222,454` B**). 추정 토큰은 UTF-8 출력 바이트 기준 `ceil(bytes / 4)`입니다.

| 명령 / 기준선 | 종료 코드 | 원본 출력 바이트 | 추정 토큰 | 소요 시간 | 전체 원본 대비 절감률 (`2,222,454 B` / `~555,614` tok) |
| :--- | :---: | ---: | ---: | ---: | ---: |
| **기준선: `src/` + `tests/` 전체 원본 문맥** | — | `2,222,454 B` | `~555,614` | — | — |
| **기준선: `src/` 원본 문맥만** | — | `1,830,509 B` | `~457,628` | — | — |
| **기준선: 원본 `cargo clippy --workspace --all-targets --message-format=json`** | `0` | `91,763 B` | `~22,941` | — | — |
| `archgate boundary --full --stateless` | `0` | `4 B` (`OK\r\n`; LF `3 B`) | `~1` | — | **>99.99%** |
| `archgate scan . --clippy off --format agent --no-cache` | `2` | `126 B` | `~32` | — | **99.99%** |
| `archgate audit --full-repo --scip off --format agent --stateless` | `0` | `167 B` | `~42` | `8.2s` | **99.99%** |
| `archgate fast --workspace --stateless` | `0` | `4 B` (`OK\r\n`; LF `3 B`) | `~1` | `16.4s` | **>99.99%** (clippy JSON `91,763 B` 대비) |
| `archgate verify --workspace --stateless` | `0` | `4 B` (`OK\r\n`; LF `3 B`) | `~1` | `70.8s` | **>99.99%** |
| `archgate check --full --fast-ast-only --stateless`\* | `12` | `1,646 B` | `~412` | — | **99.93%** (인라인 10건 + `1425`건 로그 저장) |
| `archgate review --skip-mutants --format markdown --stateless`\*\* | `11` | `2,132 B` | `~533` | — | **99.90%** |
| `FrontierReviewPacket` 하드 상한 (`max_packet_tokens`) | — | — | `<= 12,000` | — | **>=97.84%** |
| `archgate report . --no-cache --format markdown`† | `0` | `437,863 B` | `~109,466` | `20.4s` | **80.30%** (사람용 전체 덤프, 압축 게이트 아님) |

- \* 본 저장소 셀프 `check --full --fast-ast-only`는 `1,435`건(`AuditOptions` 등 공개 설정 구조체 `RG-COH-003` 위주)을 검출하며, 인라인 `10`건만 출력하고 나머지 `1,425`건은 `.rattle-gate/last_fail.log`로 저장합니다.
- \*\* 본 저장소 셀프 `review --skip-mutants`는 `rattle-gate.toml`이 `clippy.toml`(`6`)보다 엄격한 `fn_args_max = 5`를 강제하기 때문에 `RG-CLIPPY-007`(`too_many_arguments` `6/5`)에서 차단됩니다.
- † `report --format markdown`은 사람이 읽는 상세 전체 리포트입니다. 에이전트 루프에서는 `audit --format agent`, `boundary`, `fast`, `verify`, `check` 또는 `FrontierReviewPacket`을 사용하십시오.
- **소형 픽스처 오버헤드 주의:** 3파일 `parity_demo` 픽스처(`2,504 B` / `~626` 추정 tok)에서는 `FrontierReviewPacket` JSON이 `4,935 B`(`workspace_meta.estimated_tokens = 978` 추정 tok)로 원본보다 큽니다. 패킷 슬라이싱의 토큰 절감 효과는 대상 코드베이스가 고정 패킷 프레이밍 오버헤드를 넘을 때 나타납니다.

---

## 검출 동등성 실측 (순수 적대적 LLM vs. ArchGate 시스템)

결함 그룹 10종(`D01..D10`), 의도적 의미/설계 잔여 결함 2종(`R01`, `R02`), 정상 대조군 3종(`C01..C03`)을 담은 합성 Rust 픽스처(`parity_demo`, `2,504 B` / `~626` 추정 tok)를 아래 두 경로로 독립 감사했습니다.
1. ArchGate 출력을 전혀 보지 않은 콜드 읽기 전용 `rust-ste-reviewer` 서브에이전트: `VERDICT: REJECTED`, 번호 매김 검출 **14건**(`10 [BLOCKER]`, `4 [HIGH]`), 정상 대조군 오탐 `0 / 3`.
2. **LLM 0건**의 ArchGate 2단계 실행(Fail-fast 반영): 1단계는 하드 차단 활성(`boundary`, `check`, `report`), 2단계는 하드 차단 제거 후 경고 검증(`review --skip-mutants --fail-on-arch-warn`, `4.4s`, `slm_status = "SKIPPED_ARCH_WARN"`).

| 그룹 | 결함 / 대조군 | 콜드 리뷰어 (#) | ArchGate 정적 (0 LLM) | 결과 |
| :--- | :--- | :---: | :--- | :---: |
| `D01` | `domain -> infra` `DbConn` 누수 + `fetch_order` | #1 | `ARCH-001` (`domain.rs:3`) + `ARCH-LEAK-001` (`:11`) | 일치 |
| `D02` | `crate::infra::Payload { .. }` `PatStruct` FQN 간선 | #2 | `ARCH-001` (`domain.rs:17`) | 일치 |
| `D03` | `use sqlx as db;` `OrderError::Db` 누수 | #3 | `ARCH-001` (`:4`) + `ARCH-LEAK-001` (`:7`) | 일치 |
| `D04` | `pub mod sub` `sqlx::Error` 누수 | #4 | `ARCH-001` (`:24`) + `ARCH-LEAK-001` (`:25`) | 일치 |
| `D05` | `svc_a <-> svc_b` 순환 의존 | #6 | `ARCH-002` (`svc_b.rs:1`) | 일치 |
| `D06` | `src/utils.rs` 수평 유틸리티 덤프 | #12 | `ARCH-001` (`utils.rs:1`) | 일치 |
| `D07` | `deny.toml` 버전 고정 `sqlx@0.7` 드리프트 | #5 | `ARCH-DENY-SYNC` (`deny.toml:1`, 2단계) | 일치 |
| `D08` | `forward_id -> internal_id` 통과 래퍼 | #13 | `ARCH-WARN-PASSTHROUGH` (`:15`, 2단계) | 일치 |
| `D09` | `SharedState`(`Arc<Mutex<i32>>`) + `make_sink`(`Box<dyn Send>`) | #10 (묶음) | `ARCH-WARN-BOUNDARY-SYNC` (`:19`) + `ARCH-WARN-BOUNDARY-DYN` (`:21`, 2단계) | 일치 |
| `D10` | `parse_cents` 침묵 `unwrap_or_default`, `compute_tax` 빈 스텁, `weak_oracle_test` `.is_ok()` 단독 | #8, #9, #14 | `report`에서 `RG-HACK-005` (`:53`), `RG-HACK-004` (`:56`), `RG-TEST-003` (`:90`) | 일치 |
| `R01` | `init_tx` / `validate_tx` / `commit_tx` 시간적 분해 | #11 | 정적 미검출 (`0/1`), `business_logic_review_units`에 수록 | 하이브리드 |
| `R02` | `discounted_price` `saturating_add` 부호 버그 + 짝맞춤 오테스트 | #7 | 정적 미검출 (`0/1`), `business_logic_review_units` + `paired_test_assertions`에 수록 | 하이브리드 |
| `C01..C03` | `load_path(impl AsRef<Path>)`, `parse_port(&str)` (`raw.parse()`), `pub mod shadowed` 지역 `Error` | 오탐 `0 / 3` | 오탐 `0 / 3` | 정상 |

- **기계적 결함 (`D01..D10`, 리뷰어 항목 `#1..#6, #8..#10, #12..#14`):** **`12 / 12` (동등성 `100%`)**, LLM 토큰 `0`(1단계 `86~126 ms`, 2단계 `4.4s`). 1단계 `check`는 `src/infra.rs:3`의 공개 필드 `id`에 대한 `RG-COH-003`도 추가 검출했습니다.
- **정상 대조군 (`C01..C03`):** 양쪽 모두 **오탐 `0 / 3`**.
- **의미/설계 잔여 결함 (`R01`, `R02`):** ArchGate 정적 검출은 **설계상 `0 / 2`**이며, 두 항목과 `explicit_review_questions`가 `FrontierReviewPacket` (`978` 추정 tok)에 포함됩니다.
- **하이브리드 (`ArchGate 정적 + 단일 샷 FrontierReviewPacket`):** 패킷을 프런티어 리뷰어에 전달할 경우 **`14 / 14` (동등성 `100%`)**.

### 이전 로컬 3B SLM 트리아지 벤치마크 (`Nanbeige4.3-3B-Q4_K_M`, 커밋 `7d2c1d2`)

커밋 `7d2c1d2` 시점에 **`NVIDIA GeForce RTX 3060 Laptop GPU`** (`6,144 MiB` VRAM, `1,954 -> 5,181 MiB`, 부팅 `2.09s`, `ORPHAN_LLAMA=0`, `-c 8192 -fa on -ctk q8_0 -ctv q8_0 --reasoning-budget 384`)에서 균형 30케이스(`15 VIOLATION / 15 BENIGN`)로 측정한 기록입니다. **이 수치는 `Nanbeige4.3-3B-Q4_K_M` 전용이며 `Qwen4-35B-A3B`에서는 재측정하지 않았습니다.**

| 모드 | Acc | EscAcc | FPR | FNR / EscFNR | Cited | FB | `T4_TCB` | `T4_zero_conf` | p50 지연 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: |
| `A` (개선 전, 예산 없음 / 구 T4 루브릭) | `73.3%` | `73.3%` | `53.3%` | `0.0% / 0.0%` | `100.0%` | `6` | `50.0%` (`FP 3`) | `0` | `2,958 ms` |
| `A_fixed` (기본 하이브리드) | `83.3%` | `83.3%` | `33.3%` | `0.0% / 0.0%` | `100.0%` | `0` | `100.0%` (`6/6`) | `0` | `3,058 ms` |
| `B` (개선 전, 예산 `384` / 구 T4 루브릭) | `80.0%` | `80.0%` | `40.0%` | `0.0% / 0.0%` | `100.0%` | `0` | `50.0%` (`FP 3`) | `1` | `10,867 ms` |
| `B_fixed` (전체 추론 옵트인) | `93.3%` | `96.7%` | `6.7%` | `6.7% / 0.0%` | `93.3%` | `0` | `83.3%` (`FP 0, U 1`) | `0` | `10,607 ms` |

---

## 검증 명세 (Tier 0 ~ Tier 4)

파일 길이 하드 서킷 브레이커는 `RG-COH-002`, `pre-edit`, `audit` `file_bloat` 전체에서 **프로덕션 `<= 800` LOC / 전체(인라인 `#[cfg(test)]` 포함) `<= 1,100` LOC**로 통일되어 있습니다. `500` 프로덕션 LOC 미만의 응집된 모듈은 조기 분할하지 않습니다.

| 계층 | 종료 코드 | 규칙 ID | 핵심 검사 범위 |
| :--- | :---: | :--- | :--- |
| **Tier 0** | `10` | `RG-TRUST-001..004` | 신뢰 기판 SHA-256 해시(`boundaries.toml` 포함), `Cargo.toml` 린트 잠금, 기준 `#[test]` 삭제/우회 차단, 단언문 축소 차단, `[tcb]` 외부 `#[allow]` / `#[expect]` 금지 |
| **Tier 1** | `11` | `RG-CLIPPY-001..008` | `CARGO_ENCODED_RUSTFLAGS`로 강제 `-D` 주입: `unwrap_used`/`expect_used`, `panic`/`todo`/`unimplemented`/`unreachable`/`exit`, `indexing_slicing`/`string_slice`, `ptr_arg`, `needless_range_loop`, 과도한 `bool`, 복잡도/줄 수/인자 수, `unused_must_use`/`let_underscore_drop`/`map_err_ignore`/`dbg_macro`/`unsafe_op_in_unsafe_fn` |
| **Tier 2-A** | `12` | `RG-DAG-001..002`, `RG-LEAK-001` (`ARCH-LEAK-001`), `RG-TCB-001`, `RG-COH-001..005` | 계층 DAG 및 구역 내 규칙, `tarjan_scc` 순환 검출(형제 순환 시 Cohesive Merge Rule 가이드), `pub` API / `*Error` 타입 누수, `unsafe`/FFI/`asm!`/`static mut` TCB 격리, 금지 파일명(`utils`, `helpers`, `common`, `types`, `misc`, `manager`, `shared`, `aux`, `ext`, `ops`, `mod`, `*_part*`, `*_wave*`), `800 prod / 1,100 total LOC` / 중첩 `<= 4` / Fan-out `<= 12`, 비공개 필드, 열거형 위임, Tramp Data 및 Data Clumps |
| **Tier 2-A 경고** | `0` / `12`\* | `ARCH-WARN-PASSTHROUGH`, `ARCH-WARN-BOUNDARY-SYNC`, `ARCH-WARN-BOUNDARY-DYN`, `ARCH-DENY-SYNC`, `WAIVER-EXPIRED` | 직접 통과 `pub fn`(제네릭/`impl Trait` 얇은 위임과 `parse`/`trim`/`clone` 등 비-`self` 변환 제외), 공개 경계의 `Arc<Mutex>`/`Arc<RwLock>` 및 `Box<dyn Trait>`(함수, 메서드, 트레이트, 구조체 필드, 열거형 변형, 타입 별칭), `boundaries.toml` `forbid_crates`와 `deny.toml` `[bans].deny` 동기화(버전 고정 금지 제외). \*`WAIVER-EXPIRED` 또는 `--fail-on-arch-warn` 지정 시 exit `12` |
| **Tier 2-B** | `12` | `RG-RUST-001..008` | 미선언 매직 리터럴 및 하드코딩 경로/URL, 무의미 상수(`ONE = 1`), 다중 필드 `Deref`/`DerefMut`, Stringly-Typed 분기, `Box::leak`/`mem::forget`, `RefCell` 남용, 거대 `Arc<Mutex<T>>`, 제네릭 단형화 비대화 |
| **Tier 2-C** | `13` / `14` | `RG-HACK-001..005`, `RG-TEST-001..004` | 프로덕션 내부 `#[cfg(test)]`, 테스트 경로 `process::exit(0)`, 테스트 픽스처 리터럴 과적합, 빈 스텁, 침묵 `Result::Err` 삼킴, 동어반복 단언, 고립 테스트, `.is_ok()`/`.is_some()` 약한 오라클, 선택적 `cargo-mutants --in-diff` (`exit 14`) |
| **Tier 2-D** | `15` | `RG-MMD-001..006` | 선택적 Mermaid(`specs/*.mmd`) 검증(`.mmd` 파일이 없으면 자동 생략): Pre-Lock 구문/매핑/도달성/막다른 상태/간선 상한 및 양방향 `Spec \ Code`, `Code \ Spec` 차집합 |
| **Tier 3** | `16` | `RG-SLM-001..004` | 선택적 루프백 LLM 트리아지(40~80줄 슬라이스, `[STATIC_FACTS]`, 엄격 JSON 스키마, 필수 `xhigh` 추론, TCB Fail-Closed 에스컬레이션) |
| **Tier 4** | `0` / `12` / `16` | 출력 계층 | 1~3줄 인라인 반려(최대 `10`건, 원본 `.rattle-gate/last_fail.log`) 및 `architecture_warnings`·`approved_governance`가 포함된 자기완결 `FrontierReviewPacket` (`.json` + `.md`, `<= 12,000` 토큰) |

---

## 설치 및 빠른 시작

### 사전 빌드 바이너리

Windows(`x86_64-pc-windows-msvc`), Linux(`x86_64-unknown-linux-gnu`), macOS(`aarch64-apple-darwin`, `x86_64-apple-darwin`)용 릴리스 아카이브와 `SHA256SUMS.txt`가 [GitHub Releases](https://github.com/codenameis/ArchGate/releases)에 배포됩니다.

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.ps1 | iex

# 보조 도구 포함 (just, ast-grep, cargo-nextest, cargo-mutants, cargo-deny, rust-analyzer)
.\scripts\install.ps1 -WithTools
```

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/codenameis/ArchGate/main/scripts/install.sh | sh

# 보조 도구 포함
sh scripts/install.sh --with-tools
```

### 소스 빌드 (`rustc >= 1.100.1`, Edition 2024)

```bash
cargo install --locked --git https://github.com/codenameis/ArchGate
# 또는 로컬 체크아웃에서 설치
cargo install --locked --path .
```

### 자주 쓰는 실행 흐름

```bash
# 1. 초기 boundaries.toml DAG 추론 및 17종 하네스 템플릿 배포
archgate infer --write
archgate init

# 2. 무흔적 독립 스캔 또는 전체 Markdown/JSON 리뷰 리포트 생성
archgate scan path/to/repo --clippy on
archgate report path/to/repo --with-clippy --format markdown --out review.md

# 3. 빠른 게이트 및 전체 검증 게이트 (통과 시 3바이트 OK\n)
archgate boundary --full
archgate fast --workspace
archgate verify --workspace

# 4. Rattle-Gate 결정론 검사 + 리뷰 패킷 (LLM 불필요)
archgate trust-lock
archgate check --full
archgate review --skip-mutants --emit-packet .rattle-gate

# 5. 미면제 아키텍처 경고 잔존 시 즉시 실패 (SLM 및 mutants 생략)
archgate review --skip-mutants --fail-on-arch-warn --format json

# 6. 선택적 로컬 LLM 트리아지 + 에스컬레이션 패킷
archgate review --with-local-slm --skip-mutants --fail-on-escalation --emit-packet .rattle-gate
```

### 전역 항상 전체 스캔 모드 (`ARCHGATE_FULL_SCAN=1`)

`ARCHGATE_FULL_SCAN`을 `1`, `true`, `yes`, `on`, `full` 중 하나로 설정하면, 명시적으로 덮어쓰지 않은 기본 diff 명령이 전체 워크스페이스 스캔으로 승격됩니다.

| 명령 | 기본값 | `ARCHGATE_FULL_SCAN=1` 적용 시 | 덮어쓰기 |
| :--- | :--- | :--- | :--- |
| `archgate boundary` | `--diff` | `--full` | `--diff` |
| `archgate fast` | 변경 패키지 | `--workspace` | `-` |
| `archgate verify` | 변경 패키지 + rdeps | `--workspace` | `-` |
| `archgate audit` | `--touched-only` | `--full-repo` | `--touched-only` |
| `archgate hook stop` | diff 경계 | 전체 경계 | `-` |

---

## 아키텍처 경계 및 경고 예시

### 1. 공개 API 및 에러 누수 (`ARCH-LEAK-001` / `RG-LEAK-001`, 하드 차단)

모듈 스코프 별칭 해석으로 직접 경로, 크레이트 리네임, 인라인 `pub mod` 임포트를 모두 검출하며, 형제·자식 모듈에 새로 정의된 동명 심볼은 오염시키지 않습니다.

```rust
// `domain` 구역 내부 (forbid_crates = ["sqlx"], allow_depends_on = [])
use sqlx as db;

pub enum OrderError {
    Db(db::Error), // ARCH-LEAK-001: 금지 크레이트 타입 `sqlx::Error` 노출
}

pub fn fetch(conn: crate::infra::DbConn) -> Result<(), OrderError> { // ARCH-LEAK-001
    let _ = conn;
    Err(OrderError::Db(loop {}))
}

pub mod sub {
    use sqlx::Error;
    pub fn leak(e: Error) -> Error { e } // ARCH-LEAK-001
}

pub mod shadowed {
    pub struct Error; // 정상: 자식 모듈의 고유 정의는 부모/형제 `use`에 오염되지 않음
    pub fn ok(e: Error) -> Error { e }
}
```

### 2. 조치 가능한 아키텍처 경고 및 면제 결정 잠금

```toml
# boundaries.toml
[[zones]]
name = "domain"
profile = "domain_model"
modules = ["domain"]
allow_depends_on = []
forbid_crates = ["sqlx"]

[[decisions]]
id = "D-01"
statement = "Keep domain crate free of DB driver types"
rationale = "Prevents transitive coupling and simplifies unit tests"

[[waivers]]
id = "W-01"
rule = "ARCH-WARN-PASSTHROUGH"
scope = "src/domain.rs"
reason = "Stable public facade kept for external callers"
expires = "2027-06-30"
```

활성 `[[decisions]]`와 미만료 `[[waivers]]`는 `frontier_packet.md`의 `# Approved Governance Decisions & Active Waivers (Do Not Re-Flag)` 섹션에, 미면제 경고는 `# Architecture & Boundary Warnings (Action Required: Fix or Human-Approved Waiver)` 섹션에 표시됩니다. 만료된 면제는 `WAIVER-EXPIRED` 에러(`exit 12`)로 차단됩니다.

`cargo-deny`로 전이 누수를 막으려면 `forbid_crates`를 `deny.toml`의 `[bans].deny` 래퍼와 짝지어 두십시오.

```toml
# deny.toml
[bans]
wildcards = "deny"
deny = [
    { crate = "sqlx", wrappers = ["infra-db"], reason = "DB I/O isolated to infra-db" },
]
```

버전 고정 금지(`"sqlx@0.7"` 또는 `{ name = "sqlx", version = "=0.7.0" }`)는 최신 버전이 전이적으로 계속 허용되므로 `ARCH-DENY-SYNC`를 통과하지 못합니다.

---

## 선택적 로컬 LLM 사이드카 (Tier 3)

로컬 LLM 사이드카는 기본적으로 꺼져 있습니다. `--with-local-slm` 또는 `--require-slm` 없이는 ArchGate가 `llama-server`를 실행하거나 HTTP 요청을 보내지 않습니다.

### 지원 로컬 프로필

| 프로필 | 스크립트 | 모델 에셋 | 실행 참고 |
| :--- | :--- | :--- | :--- |
| **기본 자동 선택 (파일 존재 시)** | `models/start-qwen4-opencode.ps1` | `qwen4-opencode/Qwen4-35B-A3B-UD-Q3_K_XL-00001-of-00002.gguf` (+ 샤드 2 + 선택적 F16 LoRA) | `--load-mode mmap --lazy-mode on --fit on --fit-target 1024 --fit-ctx 8192` 사용. **메모리 주의:** 32 GB RAM / 6 GB VRAM 노트북에서는 CPU 오프로드된 MoE 가중치와 mmap 페이지로 시스템 RAM이 약 90~96%까지 상승할 수 있습니다. 단독 실행하거나 Nanbeige를 명시 선택하십시오. |
| **6 GB VRAM / 저메모리 대체** | `models/start-sidecar.ps1` | `Nanbeige4.3-3B-Q4_K_M.gguf` | `-ngl 99`로 로드되며 6 GB VRAM 내부에 완전히 적재되어 시스템 RAM 부담이 거의 없습니다. |

- **무결성 검증:** 자동 실행 전 모델, 형제 샤드, 선택적 LoRA의 SHA-256을 `expected_model_sha256` / `expected_lora_sha256` 또는 `SHA256SUMS.txt`와 대조합니다.
- **루프백 강제:** 비-루프백 엔드포인트를 거부합니다(기본 `http://127.0.0.1:8091/v1/chat/completions`).
- **모델 탐색 순서:** `[slm_sidecar].models_dir` -> `ARCHGATE_MODELS_DIR` -> `<root>/models` -> `~/.archgate/models` (`%USERPROFILE%\.archgate\models`) -> `<ancestor>/models` (실행 파일 상위 최대 8단계).
- **필수 추론 계약:** `loader.rs`가 `enable_thinking = true`, `tcb_enable_thinking = true`, `reasoning_effort = "xhigh"`, `reasoning_budget` 범위 `-1..=65536` (`!= 0`), `reasoning_budget > 0`일 때 `reasoning_budget < completion_cap`을 잠급니다.

```powershell
# Qwen4 상주 실행 (32 GB 호스트 RAM 점유 높음, 작업 후 중지)
powershell -ExecutionPolicy Bypass -File "models\start-qwen4-opencode.ps1" -Action background -ContextSize 16384 -ReasoningBudget 3072
powershell -ExecutionPolicy Bypass -File "models\start-qwen4-opencode.ps1" -Action status
powershell -ExecutionPolicy Bypass -File "models\start-qwen4-opencode.ps1" -Action stop

# 경량 3B 사이드카 (6 GB VRAM 안전)
powershell -ExecutionPolicy Bypass -File "models\start-sidecar.ps1" -Action background -ContextSize 8192 -ReasoningBudget 384
```

### 제한된 트리아지 작업

| 규칙 ID | `task_kind` | 목적 | 기본 Completion 상한 | 에스컬레이션 규칙 |
| :--- | :--- | :--- | :---: | :--- |
| `RG-SLM-001` | `ERR_SWALLOW_VS_FALLBACK` | 에러 삼킴 vs. 정당한 폴백 | `4096` | `VIOLATION` 및 `confidence >= 0.78` |
| `RG-SLM-002` | `BORROW_EVASION_CLONE_OR_PARSE_VIOLATION` | 빌림 회피 `.clone()` vs. 정당한 복사 | `4096` | `VIOLATION` 및 `confidence >= 0.78` |
| `RG-SLM-003` | `SEMANTIC_HOLLOW_STUB` | Def-Use를 우회하는 의미상 빈 스텁 | `4096` | `VIOLATION` 및 `confidence >= 0.78` |
| `RG-SLM-004` | `UNSAFE_SAFETY_COMMENT_ALIGNMENT` | `// SAFETY:` 전제 조건 vs. 가드 로직 | `4096` | Fail-Closed: `verdict != BENIGN` 또는 `confidence < 0.85` |

기본 샘플링 및 예산(`src/policy/rattle_config/defaults.rs`): `model = "qwen4-35b-a3b-opencode"`, `context_size = 16384`, `max_input_tokens = 6144`, `reasoning_budget = 3072`, `reasoning_effort = "xhigh"`, `fit_target_mib = 1024`, `max_slices_per_audit = 8`, `timeout_ms = 240000`, `tcb_timeout_ms = 300000`, `temperature = 0.0`, `top_p = 1.0`, `repeat_penalty = 1.05`, `seed = 42`.

---

## 설정 및 CLI 레퍼런스

### 설정 파일

1. **`rattle-gate.toml`** (엄격한 `deny_unknown_fields` 검증, [SPEC.md](SPEC.md) 참고):
   - 섹션: `[workspace]`, `[trust_boundary]`, `[clippy_force]`, `[[layers]]`, `[tcb]`, `[cohesion]`, `[rust_antipatterns]`, `[reward_hacking]`, `[mutation]`, `[[mutant_exceptions]]`, `[mermaid]`, `[slm_sidecar]`, `[frontier_packet]`.
   - 주요 기본값: `max_prod_loc = 800`, `max_total_loc = 800`, `cognitive_complexity_max = 15`, `fn_lines_max = 80`, `fn_args_max = 5`(`clippy.toml`은 `too-many-arguments-threshold = 6`), `max_packet_tokens = 12000`, `output_formats = ["json", "markdown"]`.
   - `rattle-gate.toml`이 없으면 `boundaries.toml`을 자동 변환하여 사용합니다.
2. **`boundaries.toml`** (구역 DAG 및 거버넌스 계약, [boundaries.toml](boundaries.toml) 참고):
   - `[[zones]]`(`allow_depends_on`, `allow_intra_zone`, `forbid_crates`, `allow_unsafe`, `frozen = true`, `sans_io = true`), `[[decisions]]`, `[[waivers]]`(`rule`, `scope`, `reason`, 선택적 UTC `expires = "YYYY-MM-DD"`).
   - `trust-lock`(`default_protected_globs()`)에 의해 기본 보호됩니다.
3. **`.agents/.state/scope_contract.json`** (커밋당 1회 작성하는 샷건 수정 방지 계약):
   - 현재 정확한 `head_oid`와 구체적인 `allowed_files` 경로(`*` 와일드카드 불가)가 필요하며, 5파일 초과 수정 시 계약 외부 편집을 차단합니다.

### 전역 플래그

- `--root <DIR>`: 대상 워크스페이스 루트 (기본: `.`)
- `--config <FILE>`: 명시적 `boundaries.toml` 또는 `rattle-gate.toml` 경로 (누락 시 fail-closed)
- `--baseline <FILE>`: 외부 기준선 JSON 경로
- `--offline`: Cargo 도구에 `--offline --locked`, `rust-analyzer`에 `CARGO_NET_OFFLINE=true` 전달
- `--stateless`: 디스크 AST 캐시와 `.archgate/` 로그 및 영수증 기록 비활성화

### 서브커맨드 (전체 18개)

| 서브커맨드 | 용도 | 주요 플래그 |
| :--- | :--- | :--- |
| `scan` | 무흔적 독립 `boundary` + `audit` 스캔 | `[PATH]`, `--diff`, `--no-cache`, `--format`, `--checks`, `--scip`, `--git`, `--clippy` |
| `report` | 읽기 전용 통합 Markdown/JSON/Text 리뷰 리포트 (boundary + rattle + cohesion + shotgun + hygiene + signals + 선택적 clippy/SCIP/SLM) | `[PATH]`, `--format <markdown\|json\|text>`, `--out <FILE>`, `--with-clippy`, `--scip`, `--git`, `--with-local-slm`, `--require-slm`, `--no-autostart-slm`, `--max-slm-slices <N>`, `--no-cache`, `--fail-on-issues` |
| `infer` | Cargo/`use` 그래프 기반 계층 구역 DAG 추론 | `--write`, `--force`, `--by <auto\|crate\|module>`, `--git` |
| `vet` | `boundaries.toml`과 코드/이력 드리프트 점검 | `--format`, `--window-days`, `--git` |
| `contract` | 파일별 구역 규칙, 결정 사항, LOC 상한, 심볼, 동반 변경 조회 | `<FILE>`, `--format`, `--window-days`, `--git` |
| `map` | 워크스페이스 구역 위상 및 미소속 단위 시각화 | `--format <text\|mermaid\|json>`, `--git` |
| `hook` | 빠른 에이전트 훅 게이트 | `<pre-edit\|pre-cmd\|post-audit\|session-start\|stop>`, `--block-exit-code`, `--input` |
| `init` | 내장 하네스 템플릿 17종 배포 또는 드리프트 점검 | `--check`, `--dry-run`, `--force`, `--infer`, `--toolchain` |
| `boundary` | 구역 DAG, `ARCH-LEAK-001`, SCC 순환, DDD, unsafe, frozen, 잠금 집행 | `--diff` \| `--full`, `--max-issues`, `--scope`, `--lock-config`, `--unlock-config`, `--snapshot-update`, `--write-baseline`, `--ignore-baseline`, `--strict-tools`, `--git` |
| `fast` | `boundary`, `fmt --check`, `clippy` JSON, `ast-grep` 실행 | `--workspace`, `--max-issues`, `--strict-tools`, `--git` |
| `verify` | `fast`, 테스트, `--doc`, `cargo doc` 실행 및 영수증 갱신 | `--workspace`, `--max-fail-lines`, `--max-assert-chars`, `--max-issues`, `--strict-tools`, `--git` |
| `mutants` | `MUT-001..003` 검사를 포함한 `cargo mutants --in-diff` | `--mutants-jobs`, `--mutants-timeout`, `--max-mutants`, `--strict-verify`, `--strict-tools`, `--git` |
| `audit` | 응집도, 샷건 수정, 위생, 시그널, 선택적 Rattle 리뷰 | `--touched-only` \| `--full-repo`, `--top`, `--max-hygiene`, `--window-days`, `--scip`, `--write-baseline` \| `--diff-baseline`, `--unlock-config`, `--strict-tools`, `--format`, `--rattle`, `--with-local-slm`, `--require-slm`, `--fail-on-escalation`, `--fail-on-arch-warn`, `--emit-packet`, `--base-ref` |
| `deny` | 압축 출력 기반 `cargo deny check` 실행 | `--strict-tools` |
| `check` | Tier 0 ~ Tier 2-D Rattle-Gate 결정론 검사 | `--diff` \| `--staged` \| `--full`, `--fast-ast-only`, `--hook-exit-code` |
| `spec-lock` | 선택적 Mermaid 명세(`specs/*.mmd`) 검증 및 잠금 | `[SPECS...]` |
| `trust-lock` | 보호 파일 해시(`boundaries.toml` 포함) 및 기준 테스트 잠금 봉인 | `--approve-test-removal <FILE::FN>` |
| `review` | Tier 0 ~ Tier 4 전체 파이프라인 + 거버넌스 경고 + 선택적 로컬 LLM 및 패킷 | `--with-local-slm`, `--require-slm`, `--no-autostart-slm`, `--fail-on-escalation`, `--fail-on-arch-warn`, `--skip-mutants`, `--emit-packet <DIR>`, `--base-ref <REV>`, `--format <compact\|json\|markdown>` |

### 종료 코드

**Rattle 명령 (`check`, `spec-lock`, `trust-lock`, `review`, `audit --rattle`):**

| 코드 | 열거형 변형 | 의미 |
| :---: | :--- | :--- |
| `0` | `Pass` | 실행된 모든 게이트 통과 |
| `2` | `HookBlock` | 훅 차단 오버라이드 코드 (`--hook-exit-code`) |
| `10` | `TrustViolation` | Tier 0 신뢰 경계, 테스트 잠금 또는 린트 우회 위반 |
| `11` | `ClippyForbid` | Tier 1 강제 Clippy 또는 rustc 위반 |
| `12` | `ArchOrAntipattern` | Tier 2-A/2-B DAG, `RG-LEAK-001`, `WAIVER-EXPIRED`, TCB, 응집도, 안티패턴 또는 `--fail-on-arch-warn` |
| `13` | `HackOrWeakTest` | Tier 2-C 보상 해킹 트랩 또는 약한/고립 테스트 |
| `14` | `MutationFailure` | Tier 2-C 변이 테스트 실패 (`cargo-mutants`) |
| `15` | `MermaidMismatch` | Tier 2-D Mermaid Pre-Lock 또는 그래프 차집합 불일치 |
| `16` | `SlmEscalation` | `--fail-on-escalation` 지정 시 Tier 3 SLM 에스컬레이션 |
| `64` | `ConfigOrCliError` | 설정 스키마 오류 또는 CLI 인자 오류 |
| `65` | `ToolMissing` | 필수 외부 바이너리 누락 |
| `66` | `SlmUnreachable` | 필수 로컬 SLM 서버 연결 불가 또는 SHA-256 검증 실패 |

**표준 하네스 게이트 (`scan`, `report`, `infer`, `vet`, `contract`, `map`, `init`, `boundary`, `fast`, `verify`, `mutants`, `audit`, `deny`, `hook`):**

| 코드 | 의미 |
| :---: | :--- |
| `0` | 게이트 통과, 또는 유효한 3/3 `ESCALATION.json`으로 `hook stop` 승인 |
| `1` | 아키텍처, 린트, 테스트, 설정, 드리프트, `--fail-on-issues` 또는 특권 플래그 위반 |
| `2` | 훅 차단(`pre-edit`, `pre-cmd`, `stop`) 또는 변이 테스트 실패(`MUT-001` / `MUT-002`) |

---

## 자체 아키텍처, 보안, 위협 모델 및 라이선스

### 자체 집행 5구역 DAG

ArchGate는 `Cargo.toml`의 `[lints.rust] unsafe_code = "deny"`, Edition 2024 부모-자식 서브모듈, `mod.rs` 0건, 수평 유틸리티 덤프 0건, 모든 `src/*.rs` `800`줄 미만(`src/` `168`개 파일 / `55,768`줄, `tests/` `18`개 파일 / `10,816`줄, 최대 파일 `src/boundary.rs` `708`줄) 규칙과 자체 [boundaries.toml](boundaries.toml)을 스스로 집행합니다.

| 구역 | 모듈 | 허용 의존성 | 구역 내 의존 |
| :--- | :--- | :--- | :---: |
| `L0_core` | `policy`, `workspace` | 없음 | 허용 |
| `L1_syntax_vcs` | `vcs`, `graph` | `L0_core` | 금지 |
| `L2_engines` | `guard`, `boundary`, `compressor`, `scip`, `git_history`, `scaffold` | `L0_core`, `L1_syntax_vcs` | 금지 |
| `L3a_analysis` | `cohesion`, `audit` | `L0_core` ~ `L2_engines` | `audit -> cohesion` |
| `L3b_shell` | `cli`, `main` | `L0_core` ~ `L3a_analysis` | 허용 |

### 보안 통제

- **에이전트 잠금 모드 (`ARCHGATE_AGENT=1`):** 테스트와 설정을 잠그고 `--unlock-config`, `--snapshot-update`, `--write-baseline`, `init --force`를 거부합니다.
- **정규 경로 감옥 (Canonical path jail):** 아직 생성되지 않은 대상도 가장 깊은 기존 정규 상위 경로 기준으로 해석하여 `..` 탈출, 심볼릭 링크, Windows NTFS 정션 경유 보호 파일 접근을 차단합니다.
- **무프로세스 명령 방화벽:** 인용 구간, 파이프 셸, `eval`, 명령 치환, 컴파일러 우회 환경 변수(`RUSTFLAGS`, `RUSTC_WRAPPER`), 리다이렉션, 중첩 `-c`/`-e` 스크립트를 최대 깊이 4까지 검사합니다.
- **3/3 종료 서킷 브레이커:** `.archgate/verified_receipt.json`이 현재 `HEAD` 및 `tree_sha256`과 일치할 때까지 종료를 차단하며, 연속 3회 실패 후 유효한 `.agents/.state/ESCALATION.json`이 있을 때만 에스컬레이션을 허용합니다.
- **인덱스 무손상 VCS diff:** 임시 `GIT_INDEX_FILE` 사본을 사용하여 `.git/index` SHA-256을 보존합니다.

### 위협 모델 및 명시적 비목표

| 비목표 / 한계 | 정적 검사 + 선택적 로컬 LLM이 판별할 수 없는 이유 | 책임 주체 |
| :--- | :--- | :--- |
| 도메인 경계 타당성 및 시간적 분해 | 정적 도구는 *선언된* 경계 집행과 사실 기반 스멜 경고만 가능하며, 두 모듈을 합쳐야 할지 나눠야 할지는 판단하지 못함 | 프런티어 LLM 리뷰 + 사람 오너 |
| 비즈니스 수식 및 명세 정확성 | 잘못된 세율/할인 상수와 이에 맞춘 잘못된 테스트가 짝을 이루면 AST와 변이 게이트를 통과함 | 프런티어 LLM 리뷰 + 도메인 오너 |
| 비-타입 구현 누수 및 런타임 결합 | 원시 `usize` 정렬 상수, 공유 DB 테이블, 문자열 이벤트 토픽은 Rust 타입/크레이트 간선을 남기지 않음 | 프런티어 리뷰 + 통합 테스트 |
| 일반 루프 정지성 및 분산 활성성 | 유한 `specs/*.mmd` 그래프 밖의 입력 의존 종료성 및 합의 진행성은 결정 불가능함 | 프런티어 리뷰 / Kani 또는 TLA+ |
| 외부 C/C++/GPU 바이너리 및 실제 DB 스키마 드리프트 | Rust 소스 외부의 메모리 손상과 런타임 스키마 변경은 정적으로 관측 불가함 | 통합 테스트 및 새니타이저(ASan/MSan) |
| 사전 오염된 신뢰 기판 | `trust-lock` 이전에 이미 커밋된 약한 테스트나 잘못된 `[[mutant_exceptions]]` | 사람 CODEOWNERS 감사 |

### 기여 및 라이선스

규칙 명세와 스키마는 [SPEC.md](SPEC.md), 기여 절차는 [CONTRIBUTING.md](CONTRIBUTING.md), 릴리스 노트는 [CHANGELOG.md](CHANGELOG.md), 보안 취약점 비공개 제보는 [SECURITY.md](SECURITY.md)를 참고하십시오.

[Apache License, Version 2.0](LICENSE-APACHE) 또는 [MIT License](LICENSE-MIT) 중 선택하여 사용할 수 있습니다.
