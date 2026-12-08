# Sentinel-KV

### Experimental LLVM IR Security Analyzer

**Status:** Research prototype · Not production-ready  
**Implementation:** Rust · LLVM 19 · Z3 · Ed25519  
**Primary component:** `skv-analyzer`

Sentinel-KV is an experimental static-analysis tool for examining selected memory-safety patterns in LLVM Intermediate Representation (IR). It tracks supported kernel-style allocation and pointer-provenance patterns, checks selected memory accesses using Z3, and generates `PASS`, `FAIL`, or `UNKNOWN` verdicts.

The project also implements a separate software-based attestation-validation pipeline using Ed25519 signatures, nonce binding, timestamp freshness checks, and replay-counter validation.

> **Scope:** Sentinel-KV does not prove arbitrary kernel code safe, enforce module-loading policy inside Linux, or establish hardware-backed root of trust. Its analysis and attestation mechanisms are research prototypes with restricted coverage.

---

## What it does

### 1. LLVM IR memory-safety analysis

The analyzer accepts LLVM IR (`.ll`) and bitcode (`.bc`) files using a patched `llvm-ir` parser configured for LLVM 19.

Its current analysis covers selected patterns:

| Area | Implemented behavior |
|---|---|
| Allocation tracking | Recognizes `kmalloc`, `kzalloc`, and `kcalloc` with supported constant sizes |
| Bounds checking | Checks selected `load`, `store`, `memcpy`, and `memset` operations |
| Pointer provenance | Tracks selected GEP, `bitcast`, `ptrtoint`, `inttoptr`, and constant arithmetic patterns |
| Temporal checks | Detects selected use-after-free and double-free patterns involving tracked allocations |
| DMA checks | Tracks selected `dma_alloc_coherent` and `dma_map_single` operations |
| Inline assembly | Provides conservative and trap policies |
| Solver | Uses Z3 for supported allocation-bound queries |

Unresolved or unsupported patterns can produce `UNKNOWN`. However, incomplete pointer tracking means some operations may not be analyzed at all. A clean result is therefore not proof of complete memory safety.

### 2. Human-in-the-loop verification

Sentinel-KV includes an optional approval mechanism for verification conditions (VCs).

- `--hitl-mode require` enables approval enforcement.
- `--hitl-approvals` accepts approved VC identifiers.
- `--hitl-class-approvals` accepts approved VC classes.
- `--emit-vcs` exports observed and blocked VC identifiers.

When approval enforcement is enabled, unapproved conditions do not proceed to the solver and cause a fail-closed verdict.

This is a human approval-list workflow. The current implementation does not contain an AI assistant or automated AI invariant-generation subsystem.

### 3. Attestation validation

The attestation pipeline combines Rust-side Ed25519 signature verification with a C validation bridge.

Implemented checks include:

- Detached Ed25519 signatures over token bytes.
- SHA-256 public-key fingerprint comparison.
- Timestamp freshness and maximum token age.
- Nonce binding.
- Monotonic replay-counter validation.
- File ownership and permission checks.
- Replay-state locking and synchronization in the default C backend.

The software supports three application-defined policy modes:

| Mode | Behavior |
|---|---|
| `ring0` | Standard analysis verdict behavior; no attestation token required |
| `ring-1` | Requires signed attestation and promotes unresolved analysis results to failure |
| `ring-2` | Adds a second signature/key check and requires `root_attested:true` in the token |

These labels are application-defined trust-policy modes, not actual CPU privilege rings.

**Ring-2 limitation:** The implementation verifies an additional Ed25519 signature over the same token using a separately supplied key, together with a `root_attested:true` field. It does not obtain evidence from a TPM, AMD SEV-SNP, Intel TDX, a hypervisor, or a hardware root of trust. The independence and trustworthiness of the keys must be established externally.

### 4. DMA and interrupt-analysis experiments

The analyzer contains early experiments for two kernel-specific areas.

**DMA analysis**
- Tracks selected `dma_alloc_coherent` allocations.
- Checks selected `dma_map_single` sizes against tracked allocation sizes.
- Includes an experimental `require-iommu` policy.

The current IOMMU tracking is simplified: an `iommu_map` call can mark all tracked DMA allocations in the analysis state as mapped rather than establishing a precise allocation-to-mapping relationship.

**Interrupt analysis**
- Scans for `request_irq` registrations.
- Identifies handlers containing `kfree` calls.
- Emits potential race warnings for selected memory accesses.

This is a heuristic warning mechanism, not a complete interrupt-concurrency or allocation-alias analysis.

---

## Architecture

```mermaid
flowchart TD
    A["LLVM IR / Bitcode"] --> B["LLVM IR Parser"]
    B --> C["Allocation and Pointer Tracking"]

    C --> D["Bounds Checks"]
    C --> E["Temporal Checks"]
    C --> F["DMA and IRQ Heuristics"]
    D --> G["Z3 Queries"]
    E --> G
    F --> G

    G --> H["PASS / FAIL / UNKNOWN"]
    H --> I["Ring Policy"]
    I --> J["Attestation Validation"]
    J --> K["CLI / JSON Verdict"]
```

This diagram describes the offline analysis and policy pipeline. It does not represent a Linux kernel load-time enforcement mechanism.

---

## Repository structure

```text
sentinel-kv/
├── README.md
├── skv-analyzer/
│   ├── Cargo.toml
│   ├── build.rs
│   ├── src/
│   │   ├── main.rs
│   │   ├── c/
│   │   │   ├── attestation_bridge.c
│   │   │   └── attestation_bridge.h
│   │   └── zig/
│   │       └── attestation_bridge.zig
│   └── llvm-ir-patched/
└── tests/
    ├── Makefile
    ├── safe_driver.c
    ├── unsafe_driver.c
    ├── dma_driver.c
    ├── irq_driver.c
    └── skv_stub.h
```

---

## Building

### Requirements

- Linux
- Rust toolchain supporting the 2024 edition
- LLVM 19 development libraries and `llvm-config`
- Z3 development libraries
- Clang
- C compiler and build tools

The Zig attestation backend is optional and experimental.

### Compile

```bash
cd skv-analyzer
cargo build --release
```

The executable is generated at:

```text
target/release/skv-analyzer
```

### Run diagnostics

```bash
./target/release/skv-analyzer doctor
```

### Display the feature inventory

```bash
./target/release/skv-analyzer features
```

### Generate test LLVM IR

From the repository root:

```bash
make -C tests
```

The Makefile compiles the C fixtures to LLVM IR. It does not independently execute the analyzer or verify expected verdicts.

### Analyze a fixture

```bash
cd skv-analyzer

cargo run --release -- \
  ../tests/safe_driver.ll \
  --ring ring0
```

---

## Test fixtures

The repository contains small C examples for exercising selected analysis paths.

| Fixture | Scenario |
|---|---|
| `safe_driver.c` | Basic allocation, field writes, and release |
| `unsafe_driver.c` | Out-of-bounds write |
| `dma_driver.c` | DMA mapping larger than the tracked allocation |
| `irq_driver.c` | Potential interrupt-related use-after-free |

These are synthetic LLVM IR test inputs, not a comprehensive Linux kernel-driver test suite.

The Rust unit tests currently cover selected HITL approval behavior, approval-file parsing, and secure output-file permissions. They do not establish comprehensive analyzer correctness.

---

## Attestation usage

Generate a text token template:

```bash
./target/release/skv-analyzer token-template --ring ring-1
```

The generated template is only a starting point. Its timestamp, nonce, counter, and detached signature must be supplied correctly before validation.

A Ring-1 check has the following general form:

```bash
./target/release/skv-analyzer \
  --ring ring-1 \
  --attestation-token token.txt \
  --attestation-max-age-sec 300 \
  --attestation-nonce "$NONCE" \
  --attestation-replay-state replay.state \
  --attestation-pubkey attest.pub.b64 \
  --attestation-signature attest.sig.b64 \
  --attestation-key-fingerprint "$KEY_FP" \
  attest-check
```

The detached signature must cover the exact token bytes. Public keys, signatures, tokens, and replay-state files must be managed as trusted inputs.

The C backend is the default. The optional Zig backend is experimental and does not currently provide equivalent replay-state locking and validation guarantees.

---

## Verdicts and output

| Exit code | Meaning |
|---|---|
| `0` | `PASS` |
| `10` | `FAIL` |
| `20` | `UNKNOWN` |
| `1` | Runtime or internal error |
| `12` | Doctor diagnostics failed |

Machine-readable output is available through:

```bash
./target/release/skv-analyzer \
  ../tests/safe_driver.ll \
  --ring ring0 \
  --json
```

Verdict files can be written using `--verdict-out`. The output writer applies restrictive file permissions (`0600`).

---

## Known limitations

The current implementation has important limitations:

1. **Restricted analysis coverage:** It does not comprehensively analyze arbitrary LLVM IR, all kernel allocation APIs, or every pointer transformation.
2. **Simplified layout calculations:** Type sizing and GEP offset calculations use simplifying assumptions rather than complete target data-layout and structure-padding calculations.
3. **Analysis-state scope:** Some pointer and allocation-tracking state is shared across function iteration, which can affect results between functions.
4. **Temporal safety:** Use-after-free and double-free checks cover selected tracked patterns, not arbitrary aliases, interprocedural ownership, or concurrent execution.
5. **IRQ analysis:** The current heuristic does not establish precise allocation aliasing between interrupt handlers and each reported access.
6. **IOMMU analysis:** The current `require-iommu` implementation does not reliably pair each DMA allocation with its corresponding IOMMU mapping.
7. **Proof output is unfinished:** `--emit-proof` currently writes a placeholder trace rather than a validated LFSC or RUP proof certificate.
8. **Equivalence-summary output is unfinished:** The option is declared, but the current execution path does not generate the advertised summary.
9. **Runtime fallback is metadata only:** The selected fallback policy is resolved and reported in verdict output; the analyzer does not activate an ARM MTE, IntegriTag, or software runtime enforcement mechanism.
10. **No hardware trust integration:** Attestation is software-based and does not establish a hardware-backed root-of-trust chain.
11. **No kernel enforcement integration:** The analyzer does not load, reject, instrument, or isolate Linux kernel modules.

A `PASS` verdict means only that no issue was detected in the subset of patterns successfully checked. It must not be interpreted as a formal proof that the entire module is safe.

---

## Research direction

The project's research focus is improving the reliability of LLVM IR analysis for kernel-style code.

Potential areas of further work include:

- More accurate allocation provenance and pointer tracking.
- Target-aware data-layout and GEP calculations.
- Stronger temporal-safety analysis.
- Better DMA and interrupt-related analysis.
- Reproducible test suites with expected-verdict assertions.
- Attestation backend parity and stronger trust-boundary validation.

The project requires broader evaluation and independent validation before its analysis can be used as a security enforcement gate.

---

## License

A project-level `LICENSE` file is not currently present at the repository root. Add an explicit project license before advertising a repository-wide license.

The vendored `llvm-ir-patched` dependency retains its own license file.

---

**Sentinel-KV** — Experimental analysis for kernel-oriented software security.
