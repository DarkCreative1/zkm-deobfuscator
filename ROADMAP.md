# Roadmap

This roadmap is a planning document, not a promise. Items move as maintainer
capacity and user reports dictate. Version numbers are indicative.

## Near term (next release, suggested v1.1.0)

The changes listed under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md):
safe-by-default static analysis, atomic verified output, JUnit 5 integration,
hardened archive parsing, JSON reporting, CI/release hardening, and the
documentation set. Release checklist: [docs/RELEASE_PROCESS.md](docs/RELEASE_PROCESS.md).

## Short term

- **Organize `AllTests` into coherent JUnit suites.** The 314-assertion corpus
  suite still runs as one monolithic class (wrapped by
  `RegressionCorpusTest`). Split it by concern (crypto, string recovery, flow
  simplification, renaming, end-to-end) without losing a single assertion.
- **Reduce global mutable state further.** `Pipeline` still keeps static
  per-run caches (`staticTableCache`); move them into a per-run context object
  passed through the passes, and make concurrent runs safe.
- **Replace remaining silent exception swallowing** in recovery passes with
  counted, reported diagnostics (some `catch (Throwable) -> null` fallbacks
  are intentional best-effort behavior; they should at least be countable).
- **Performance:** continue profiling with JFR on larger real-world inputs;
  the known remaining hot spots are documented in `docs/BENCHMARKS.md`.

## Medium term

- **Whole-program seed propagation for externally-threaded keys.** The
  largest known recovery gap: integer sites whose ZKM key arrives through a
  parameter from outside the jar stay opaque (`int_unresolved`). Recovering
  them needs interprocedural seed propagation across the call graph boundary.
- **Changelog-free name recovery improvements.** `SemanticRenamer` recovers
  some names from usage patterns; extend the evidence base (call-site
  naming, string constants, override hierarchies) while keeping the
  "never guess" rule.
- **Additional ZKM versions.** The corpus covers 13.0.0 and 27.0.0. Add
  fixtures for other versions as they are legitimately available.
- **Decompiler-integrated verification.** Optional cross-check of output
  against a real decompiler's reading to catch semantic drift the bytecode
  verifier cannot see.

## Long term / open questions

- Plugin API for custom recovery passes (currently all passes are built in).
- Incremental processing for very large jars (streaming archive reads instead
  of whole-jar maps).
- Reproducible-build verification in CI (build twice, compare SHA-256) as a
  permanent gate rather than a manual check.

## Maintenance tasks (good first contributions)

- Translate remaining Turkish identifiers/comments in test assertion messages
  to English (user-facing diagnostics are already translated).
- Add more synthetic malformed-input fixtures to `ArchiveValidationTest`.
- Improve JavaDoc coverage on the older passes (`MiniInterpreter`,
  `Rewriter`, `FlowSimplifier` are the least documented large classes).
- Keep `lib/SHA256SUMS` and action pins current (Dependabot helps with the
  latter).
