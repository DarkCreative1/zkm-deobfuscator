# Testing

## Running the tests

```bash
./gradlew test            # everything (JUnit 5 + corpus suite)
./gradlew build           # tests + jars + lint gate
./gradlew test -Pcoverage # additionally produce a JaCoCo report
                          # (build/reports/jacoco/test/html/index.html);
                          # the first run needs network to fetch the agent
```

Plain builds are fully offline: JUnit and ASM are vendored under `lib/`.
Only the optional JaCoCo agent is resolved from Maven Central (and cached by
Gradle afterwards).

## What runs

### JUnit 5 suite (`src/test/java/com/zkmdeobf/`)

| class | covers |
| --- | --- |
| `RegressionCorpusTest` | runs the historical `AllTests` suite (314 assertions over the six-jar corpus) in a subprocess; every pre-existing assertion stays covered |
| `CliTest` | help/version output, exit codes 0/1/2, input==output refusal, missing input, unwriteable output, static default, `--dyn` warning |
| `ArchiveValidationTest` | duplicate entries, traversal/absolute/backslash names, entry-count/entry-size/total-size limits (injected small), malformed class bytes, boundary conditions, atomic round-trip |
| `SafeDefaultsTest` | `Config` defaults; a synthetic marker jar proves the default pipeline executes **no** input code, and that `DynamicRecovery` provably does when opted in |
| `AtomicOutputTest` | atomic write creates/replaces cleanly; failed writes leave the target untouched and no temp files |
| `TimeoutTest` | `--run` timeout exits nonzero within the bound; `--run` failure exits nonzero; success exits zero |
| `JsonReportTest` | report contents on success and failure; balanced-JSON structural check |
| `ConfigTest` | defaults, withers, legacy property bridge |

All fixtures are synthetic (built with ASM inside the test, in `@TempDir`
directories) or copied from `corpus/fixtures/`. **No test executes
third-party code.**

### `AllTests` (historical corpus suite)

`src/test/java/com/zkmdeobf/AllTests.java` is the original assertion suite:
314 assertions covering crypto primitives, string/integer recovery, flow
simplification, renaming, parameter restoration, changelog restore, and
end-to-end runs of the six corpus jars. It opts in to dynamic recovery
explicitly (`zkmdeobf.dyn=true` at suite start) because every fixture it touches
is first-party demo code built from `corpus/src/`.

It is gradually being organized into the JUnit suites above; the wrapping
test guarantees no assertion is lost during the migration.

## Coverage caveat (read before quoting numbers)

The JaCoCo report instruments the Gradle test worker JVM only. Two large
parts of the suite deliberately run in **subprocesses** and are therefore not
instrumented:

- `RegressionCorpusTest` runs `AllTests` in a subprocess (isolation from
  worker-JVM state; `AllTests` sets global system properties and spawns its
  own CLI subprocesses that need a real classpath);
- the CLI tests spawn `Main` in a subprocess (the CLI exits via
  `System.exit`).

So the reported percentage (roughly 13 % instruction coverage at the time of
writing) covers the in-process JUnit tests, not the whole suite. Treat it as a
floor, not a project-wide figure. Raising it means either running `AllTests`
in-process behind a property-leak guard, or attaching the JaCoCo agent to the
subprocesses — both are listed as future work, not done yet.

## CI matrix

GitHub Actions runs the full suite on:

- Ubuntu Latest, JDK 17 and 21
- Windows Latest, JDK 17 and 21

plus a static-only third-party smoke test (commons-io 2.15.1, checksum-pinned)
that asserts the safe default holds (no dynamic-recovery warning) and the
output verifies. Test reports (JUnit XML, HTML, JaCoCo, SBOM) are uploaded as
workflow artifacts. Vendored dependency checksums are verified on every run.

## Writing new tests

- Use `TestSupport` for subprocess CLI runs, synthetic jar construction and
  fixture copying.
- Build hostile inputs with ASM or raw zip writes in `@TempDir`; never download
  samples in tests.
- For archive-limit tests, inject small `ClassIO.Limits` via the
  package-private `readJar`/`readRaw` overloads instead of building huge files.
- If a test needs the tool to execute jar code, say so in the test name and
  comment — execution must always be an explicit, visible choice.
