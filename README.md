# zkm-deobfuscator

[![Java](https://img.shields.io/badge/java-17%2B-ED8B00?logo=openjdk&logoColor=white)](https://adoptium.net/)
[![License](https://img.shields.io/badge/license-MIT-2ea44f.svg)](LICENSE)
[![CI](https://github.com/DarkCreative1/zkm-deobfuscator/actions/workflows/ci.yml/badge.svg)](https://github.com/DarkCreative1/zkm-deobfuscator/actions/workflows/ci.yml)

A static deobfuscator for jars protected with **Zelix KlassMaster** (ZKM). It
restores class, field and method names, decrypts string and integer constants,
removes ZKM control-flow noise, and emits a verified runnable jar.

Current version: **v1.0.3**

(See [CHANGELOG.md](CHANGELOG.md) for what is in development.)

---

## Safety model (read this first)

- **Static analysis is the default.** No code from the input jar is loaded or
  executed unless you explicitly pass `--dyn`.
- `--dyn` (dynamic recovery) loads the input jar and runs its class
  initializers and static helpers **on your machine, without sandboxing**.
  Use it only on jars you authored or fully trust, and only for authorized
  analysis.
- `--run <main>` executes the **output** jar in a child JVM with a bounded
  heap and a wall-clock timeout. Same trust requirement.
- Output is written **atomically, only after verification succeeds**. A failed
  run never leaves a partial or unverified jar, and the input file is never
  overwritten.
- This tool is for defending and maintaining **your own** software (recovering
  from a lost source tree, auditing your own protected builds). Do not use it
  on software you do not have the rights to analyze. See [SECURITY.md](SECURITY.md).

## Requirements

- JDK 17 or newer (developed and tested on Temurin 17 and 21).
- The distributed jar is self-contained (ASM is bundled). Building from source
  needs no network access: all dependencies are vendored under `lib/`.

## Quick start

Download the self-contained jar from the
[releases page](https://github.com/DarkCreative1/zkm-deobfuscator/releases):

```bash
java -jar zkm-deobfuscator-1.0.3-all.jar input.jar -o output.jar
```

Restore exact original member names with the ZKM changelog:

```bash
java -jar zkm-deobfuscator-1.0.3-all.jar input.jar -o output.jar --map changelog.txt
```

Build from source:

```bash
./gradlew build          # compiles, runs the full test suite, builds jars
./gradlew fatJar         # build/libs/zkm-deobfuscator-<version>-all.jar
java -jar build/libs/zkm-deobfuscator-<version>-all.jar input.jar -o output.jar
```

## CLI

```text
java -jar zkm-deobfuscator.jar <input.jar> [options]
```

| option | effect |
| --- | --- |
| `-o, --output <file>` | write the deobfuscated jar (atomically, after verification) |
| `--map <file>` | ZKM changelog used to restore exact original names |
| `--rename` / `--no-rename` | enable/disable heuristic name generation (default: on). Names from `--map` always apply |
| `--dyn` | opt in to dynamic recovery: execute input-jar code on the host JVM (default: off, static only) |
| `--no-dyn` | explicitly disable dynamic recovery (the default) |
| `--run <main>` | run a class from the produced jar afterwards; requires `--output` |
| `--run-timeout <s>` | wall-clock timeout for `--run` (default 120) |
| `--json <file>` | write a machine-readable JSON report of the run |
| `-h, --help` | show help |
| `-V, --version` | show the version |

Exit codes: `0` success (verification passed), `1` processing, verification,
output-write or `--run` failure (including timeouts), `2` bad command line.

Counters printed after a run (all count repaired sites; nothing is guessed):

- `str_patched` — encrypted string literals restored
- `str_skipped` — sites left untouched (pattern not recognised). Non-zero means the jar is not fully clean
- `salted_groups` — ZKM seed values recovered for salted string decryptors
- `int_patched` / `int_unresolved` — recovered / still-opaque integer constants
- `handlers_removed` — fake exception handlers removed
- `flow_folded` — opaque predicates and constant branches folded
- `dead_removed` — dead stores, unreachable code and ZKM-generated members removed
- `ref_inlined` — ZKM resolver calls inlined
- `param_calls` / `param_callees` — packed call arguments / callee signatures restored
- `renamed` — members renamed

A `verify:` line follows. `OK` means every output class re-parses, its stack
frames recompute cleanly, and every in-jar reference resolves.

## How it works

```text
read jar (validated, size-capped)
  -> whole-program seed propagation (SeedResolver)
  -> constant-expression folding of call-site arguments (ConstEval)
  -> string decryption, incl. salted decryptors (StringRecovery, StringDecryptor)
  -> integer / long recovery (IntRecovery, LookupRecovery)
  -> reference resolver inlining (ReferenceResolver)
  -> parameter unpacking (ParamRestorer)
  -> control-flow cleanup (FlowSimplifier, Rewriter, DeadArgs)
  -> dead member removal (Rewriter, ClinitRegenerator)
  -> name restoration (ChangeLogMap, SemanticRenamer, Renamer)
  -> verification (Verifier: re-parse, recompute frames, resolve references)
  -> atomic write
```

Design rules:

- **Never guess.** Unrecognised sites are skipped and counted
  (`str_skipped`, `int_unresolved`) instead of being rewritten approximately.
- **Verify before writing.** Output is checked in memory, written to a temp
  file, re-read, and only then moved into place.
- **Reflection-aware.** Risky rewrites are skipped when reflection is present.
- **Static by default.** Dynamic recovery is a single isolated, opt-in
  component (`DynamicRecovery`).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the module map and
[docs/LIMITATIONS.md](docs/LIMITATIONS.md) for what this tool cannot do.

## Verification and testing

```bash
./gradlew test           # JUnit 5 suite + the 314-assertion corpus suite
./gradlew build          # everything above plus jars
./gradlew test -Pcoverage # plus JaCoCo report (first run needs network)
./gradlew deobfuscateAll # regenerate corpus/jars/*/deobf.jar (byte-identical)
./gradlew sbom           # SPDX 2.3 software bill of materials
```

The bundled corpus is six first-party demo programs (sources in `corpus/src/`)
protected with ZKM 13.0.0 and 27.0.0; the committed `deobf.jar` files
regenerate **byte-identical**. CI runs the suite on Ubuntu and Windows with
JDK 17 and 21. See [docs/TESTING.md](docs/TESTING.md) and
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

Tested configurations: Temurin JDK 17 and 21 on Ubuntu Latest and Windows
Latest (CI matrix). Other JDKs/OSes are expected to work (pure Java 17) but
are not continuously tested.

## Results on the bundled corpus

| corpus | ZKM | output equals original | classes | fields | methods |
| --- | --- | --- | --- | --- | --- |
| `demo1-zkm27` | 27.0.0 | yes | 2/2 | 2/2 | 2/2 |
| `demo2-zkm27` | 27.0.0 | yes | 2/2 | 4/4 | 20/20 |
| `demo3-zkm27` | 27.0.0 | yes | 9/9 | 20/20 | 46/46 |
| `demo1-zkm13` | 13.0.0 | yes | 2/2 | 2/2 | 2/2 |
| `demo2-zkm13` | 13.0.0 | yes | 2/2 | 4/4 | 20/20 |
| `demo3-zkm13` | 13.0.0 | yes | 9/9 | 20/20 | 46/46 |

These numbers cover the bundled first-party corpus only; they are not a claim
about arbitrary third-party jars.

## Project layout

```text
build.gradle, gradle.properties, gradlew   Gradle build (offline-capable)
lib/                                       vendored ASM + JUnit jars, checksums, provenance
src/main/java/com/zkmdeobf/                implementation
src/test/java/com/zkmdeobf/                JUnit 5 suite + AllTests corpus suite
corpus/src/                                first-party demo sources
corpus/jars/                               original / obfuscated / deobfuscated jars
corpus/changelogs/                         ZKM changelogs for the corpus
corpus/fixtures/                           small synthetic jars
corpus/obfuscate/                          ZKM scripts used to build the corpus
docs/                                      architecture, testing, benchmarks, limitations
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Good first issues are tagged in the
issue tracker; [ROADMAP.md](ROADMAP.md) lists planned work.

## License

MIT. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
for the bundled ASM (BSD-3-Clause) and test-only JUnit (EPL-2.0) components.

Zelix KlassMaster is a commercial product of Zelix Pty Ltd. This project is
not affiliated with or endorsed by Zelix.
