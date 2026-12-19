# Contributing to zkm-deobfuscator

Thanks for considering a contribution. This project is a single-maintainer
open-source tool; these guidelines exist to keep contributions reviewable and
the codebase healthy.

## Ground rules

- **Authorized use only.** Contributions must not expand the tool's ability to
  bypass third-party protections. Work on understanding, verifying and
  cleaning up *your own* protected builds is welcome.
- **Do not weaken tests.** Existing assertions may be extended or reorganized,
  never deleted or silently relaxed. If a change intentionally alters
  behavior, update the test and document why in the PR.
- **Never execute untrusted code in tests.** Test fixtures are synthetic and
  built in the test itself (see `TestSupport`) or come from `corpus/`, which
  contains only first-party demo code.
- **Preserve offline builds.** New dependencies should be avoided; if one is
  truly needed, discuss it in an issue first (vendoring under `lib/` with a
  recorded SHA-256 is the established pattern).

## Getting started

```bash
# JDK 17+ required
./gradlew build          # compile + full test suite + jars
./gradlew test           # just the tests
./gradlew fatJar         # the self-contained runnable jar
```

The full test suite includes the historical `AllTests` corpus suite (314
assertions over the bundled six-jar corpus) wrapped by
`RegressionCorpusTest`, plus JUnit 5 tests for the CLI, archive validation,
safe defaults, atomic output, timeouts and JSON reporting.

## Making a change

1. Open an issue first for anything beyond a small fix, so we can agree on
   direction.
2. Create a branch from `main`.
3. Keep changes focused; match the existing code style (4-space indent,
   no wildcard imports in new files, Javadoc on public types).
4. The build enforces `-Xlint:all -Werror` — fix warnings, don't suppress
   them (a targeted `@SuppressWarnings` with a comment is acceptable when the
   warning is intentional).
5. Run `./gradlew build` before submitting. If you changed pipeline behavior,
   also run `./gradlew deobfuscateAll` and confirm the corpus jars either
   stay byte-identical or that you can explain every difference.
6. Update `CHANGELOG.md` under `[Unreleased]` and the docs if behavior,
   CLI or safety defaults changed.

## Pull request checklist

- [ ] `./gradlew build` passes locally
- [ ] New behavior is covered by a test (synthetic fixtures, no untrusted code)
- [ ] No existing assertion was weakened
- [ ] `CHANGELOG.md` updated
- [ ] Docs updated if CLI, safety defaults or architecture changed
- [ ] The PR describes *why*, not just *what*

## Code of conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
