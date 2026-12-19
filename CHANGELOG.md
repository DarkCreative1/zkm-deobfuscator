# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Release workflow now **fails** when `gradle.properties` disagrees with the
  tag or `CHANGELOG.md` lacks a non-empty section for the version (previously
  a missing section silently produced a placeholder release description).
  `gradle.properties` is the single version source; the `-Pversion` override
  was removed.
- JaCoCo now instruments the subprocess tests too (corpus suite and CLI runs)
  and merges their exec data: measured instruction coverage rose from ~13 %
  to ~71 %.

### Documentation

- Documented the atomic-write fallback (plain move when the filesystem
  rejects `ATOMIC_MOVE`) and the remaining execution limits of `--dyn`/`--run`
  (no sandbox, direct-child-only timeout kill, capture cap vs. child lifetime).

(no other changes yet)

## [1.0.4] - 2026-12-19

### Security

- **Dynamic recovery is now opt-in.** Analysis is purely static by default: no
  code from the input jar is loaded or executed unless `--dyn` (CLI) or
  `Config.dynamicRecovery=true` / `zkmdeobf.dyn=true` (API) is passed
  explicitly. `--dyn` prints a warning that input code will run on the host
  JVM without sandboxing. The legacy `--no-dyn` flag is still accepted.
- Output is written **atomically and only after verification succeeds**: the
  jar is built in a temporary file, re-read to prove it is well-formed, and
  moved into place. A failed verification or write leaves no output file and
  never touches an existing one. Previously the output was written before
  verification, so a failed run could leave a broken jar on disk.
- The CLI refuses to overwrite the input file (`input == output` exits 2).
- Archive parsing hardened: duplicate entry names are rejected (previously
  silently overwritten), entry names with absolute paths, `..` segments,
  backslashes, colons or NUL bytes are rejected, the entry-count limit now
  counts **all** entries (previously `readJar` counted only `.class` entries
  and had an off-by-one), and malformed class bytes are reported as an
  `IOException` naming the entry.
- `--run` hardening: the child JVM gets a bounded heap (`-Xmx512m`), console
  output capture is capped at 1 MiB (the stream keeps draining so the child
  never blocks), the timeout is configurable (`--run-timeout`, default 120s),
  and the child is always destroyed on exit paths.

### Fixed

- **`--run` timeout now exits nonzero.** Previously a timed-out child printed
  "run FAILED: timeout" but the process exited 0.
- **Verification false positive on external superinterfaces.** References that
  resolve through a superinterface outside the jar (for example an erased
  bridge method dispatching through a JDK interface) were reported as
  unresolved, failing otherwise-valid output. The hierarchy walk is now
  recursive and asks the JVM about every external node, interfaces included.
  (Found by running the tool on commons-io 2.15.1; the fixed output was
  verified at runtime with a reflective bridge-dispatch check.)
- External-method reflection used malformed class names for object and array
  parameter types, so the JVM fallback always answered "unknown" (lenient).
  It now uses `Type.getClassName()` and returns real answers.
- Test helper deadlock: the suite's CLI subprocess helper waited for the
  child before draining its stdout, which deadlocks once the child's output
  exceeds the OS pipe buffer (latent; the longer help text exposed it).

### Added

- `--json <file>` writes a machine-readable JSON report (counters, skipped
  sites, verification result, `--run` outcome, error) atomically.
- `--run-timeout <seconds>` configures the `--run` wall-clock limit.
- Typed, immutable `Config` record; `Pipeline.deobfuscateJar(String, Config)`
  is the primary API. The property-based `deobfuscateJar(String)` is kept as a
  deprecated compatibility path.
- Execution-based recovery is isolated in `DynamicRecovery` (a single
  auditable class); verification lives in `Verifier`; subprocess handling in
  `ProcessRunner`; JSON writing in `JsonReport`.
- JUnit 5 test suite (39 tests) integrated with `./gradlew test`, wrapping the
  historical 314-assertion `AllTests` corpus suite in a subprocess so every
  existing assertion stays covered. New tests cover CLI exit codes, archive
  validation, safe defaults (synthetic marker jar proves no input code runs by
  default), atomic output, timeouts and the JSON report.
- JaCoCo coverage reporting, opt-in via `-Pcoverage` (keeps plain builds fully
  offline).
- `./gradlew sbom` generates an SPDX 2.3 JSON software bill of materials.
- `lib/SHA256SUMS` + `lib/README.md` record the provenance and checksums of
  the vendored ASM and JUnit jars (verified against Maven Central); CI
  verifies them on every run.
- Reproducible builds: the fat jar is byte-identical across rebuilds
  (verified by SHA-256).
- Compiler lint gate: `-Xlint:all -Werror`.
- CI: Ubuntu + Windows × JDK 17/21 matrix, pinned action SHAs, job timeouts,
  concurrency groups, test-report artifacts, vendored-checksum verification,
  and a static-only third-party smoke test with a pinned jar checksum.
- CodeQL workflow, Dependabot (github-actions + gradle), issue/PR templates.

### Changed

- User-facing diagnostics are now in English (previously mixed Turkish).
- `--no-rename` semantics documented precisely: it disables heuristic name
  *generation*; names supplied via `--map` still apply.
- The release workflow now publishes only stable versioned tags (`v*`) and no
  longer force-moves a mutable `latest` tag or replaces a mutable release on
  every push to `main`. Existing published releases are untouched.
- Gradle `test` task is enabled (previously disabled; tests ran through a
  custom `corpusTest` task, which is removed — `./gradlew test` now runs
  everything, including the corpus suite).
- Project version lives in `gradle.properties` (1.0.3) instead of defaulting
  to 1.0.0.

### Performance

- Profiled with JFR and fixed an O(n²) hot spot in the WIP branch-folding
  pass: jump-target sets were recomputed (full method scan + HashSet
  allocation) for every candidate instruction. They are now computed once per
  pass. CLI run on `demo3-zkm27` improved from ~1.05 s to ~0.66 s median
  (-36 %) with byte-identical corpus output. See `docs/BENCHMARKS.md`.

## [1.0.3] - 2026-10-03

### Changed

- Release workflow triggers on pushes to `main` as well as tags.
- README jar examples synced with the release version.

## [1.0.2] - 2026-10-01

### Changed

- Release version follows the git tag; README version sync workflow added.

## [1.0.1] - 2026-10-01

### Added

- Full help screen when the jar is run with no arguments.

## [1.0.0] - 2026-10-01

### Added

- Initial public release: static deobfuscator for Zelix KlassMaster jars
  (name restoration, string/integer constant recovery, control-flow cleanup,
  verification), self-contained runnable jar, bundled six-jar regression
  corpus (ZKM 13.0.0 and 27.0.0).

[Unreleased]: https://github.com/DarkCreative1/zkm-deobfuscator/compare/v1.0.4...HEAD
[1.0.4]: https://github.com/DarkCreative1/zkm-deobfuscator/compare/v1.0.3...v1.0.4
[1.0.3]: https://github.com/DarkCreative1/zkm-deobfuscator/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/DarkCreative1/zkm-deobfuscator/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/DarkCreative1/zkm-deobfuscator/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/DarkCreative1/zkm-deobfuscator/releases/tag/v1.0.0
