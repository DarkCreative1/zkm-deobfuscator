# Architecture

## Overview

zkm-deobfuscator is a single-module Java 17 application built on ASM. It reads
a jar into memory as ASM tree nodes, applies recovery passes in dependency
order, verifies the result, and writes it atomically.

```text
Main (CLI: args, help, exit codes, output, --run)
  -> Config (typed, immutable run configuration)
  -> Pipeline.deobfuscateJar(input, config)   coordination + statistics
       -> ClassIO            archive read (validated, capped) / write (atomic)
       -> SeedResolver       whole-program seed propagation
       -> ConstEval          call-site argument folding
       -> StringRecovery     salted (III) string decryptors
       -> StringDecryptor    lookup / DES / field-table string sites
       -> TableExtractor     decrypt tables from <clinit> (static + emulated)
       -> IntRecovery        (IJ)I/J value recovery
       -> LookupRecovery     integer lookup tables
       -> ReferenceResolver  resolver-class / invokedynamic inlining
       -> ParamRestorer      parameter packing analysis + rewrite
       -> FlowSimplifier     branch folding, constant propagation
       -> Rewriter           handlers, dead code, dead members
       -> DeadArgs           dead-argument neutralisation cascade
       -> ClinitRegenerator  minimal <clinit> emission
       -> ChangeLogMap       ZKM changelog parsing
       -> SemanticRenamer    usage-based name inference
       -> Renamer            reflection-safe heuristic renaming
       -> DynamicRecovery    OPT-IN execution boundary (off by default)
       -> Verifier           re-parse, frame recompute, reference resolution
  -> ProcessRunner           --run child JVM (bounded heap/timeout/output)
  -> JsonReport              optional --json report
```

Support classes: `Crypto` (XOR/rolling-XOR/DES/MUTF-8 primitives),
`MiniInterpreter` (bounded JVM emulator used by static recovery),
`DesStrings`, `ChangelogBuilder` (builds a changelog from a named reference
jar).

## Module responsibilities

| class | responsibility |
| --- | --- |
| `Main` | CLI only: parsing, help, exit codes (0/1/2), output orchestration |
| `Config` | immutable typed configuration; legacy system-property bridge |
| `Pipeline` | pass ordering, statistics, per-run caches; no CLI concerns |
| `ClassIO` | archive I/O with resource limits and entry validation; atomic write; instruction helpers |
| `Verifier` | output verification, separate from transformation so the pre-write checks stay auditable |
| `DynamicRecovery` | the **only** class that loads input-jar code; instantiated solely on explicit opt-in |
| `ProcessRunner` | `--run` subprocess with heap/timeout/output bounds |
| `JsonReport` | dependency-free JSON writer for `--json` |

## Security boundaries

1. **Archive boundary (`ClassIO`).** All input bytes pass through capped,
   validating readers: per-entry and total size caps, entry-count cap,
   duplicate-name rejection, entry-name validation (no absolute paths, `..`,
   backslashes, colons, NUL), malformed-class wrapping.
2. **Execution boundary (`DynamicRecovery`).** Input-jar code runs only when
   `Config.dynamicRecovery()` is true. The loader's parent is the platform
   class loader so input classes cannot see the tool's own classes. There is
   no sandbox — see `SECURITY.md`.
3. **Output boundary (`Verifier` + atomic write in `ClassIO`/`Main`).**
   Nothing reaches the destination path unless it re-parses, recomputes
   frames, resolves references, and re-reads cleanly from the temp file.
   The final move is atomic where the filesystem supports it, with a
   documented plain-move fallback (see `docs/LIMITATIONS.md`).
4. **Subprocess boundary (`ProcessRunner`).** `--run` children get `-Xmx`, a
   wall-clock timeout, a capture cap, and guaranteed destruction.

## Concurrency

Runs are single-threaded. `Pipeline` keeps two static caches
(`staticTableCache`, cleared per run) left over from earlier versions; making
them per-run context state is on the roadmap. The CLI is not reentrant within
one JVM; use separate processes for concurrent runs.

## Error handling

- CLI usage errors exit 2 with a message on stderr.
- Processing/verification/write/run failures exit 1; the optional JSON report
  is still written with `"ok": false` and an `error` field.
- Recovery passes are best-effort by design: a pass that cannot resolve a site
  skips it and counts it (`str_skipped`, `int_unresolved`) rather than
  guessing. Unexpected pass failures are caught per class/phase and recorded
  as diagnostic notes instead of aborting the whole run.
