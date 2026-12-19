## Summary

<!-- What does this PR change, and why? Link the issue if one exists. -->

## Changes

<!-- Bullet list of the concrete changes. -->

## Verification

<!-- What did you run? Minimum: ./gradlew build. If pipeline behavior changed,
     also ./gradlew deobfuscateAll and state whether the corpus jars stayed
     byte-identical. -->

- [ ] `./gradlew build` passes
- [ ] Corpus jars regenerate byte-identical (or differences are explained below)
- [ ] New behavior is covered by a test (synthetic fixtures only, no untrusted code)

## Safety checklist

- [ ] No existing test assertion was deleted or weakened
- [ ] No new execution of input-jar code by default (dynamic recovery stays opt-in)
- [ ] No new dependency (or it is vendored under lib/ with a recorded SHA-256)
- [ ] `CHANGELOG.md` updated under `[Unreleased]`
- [ ] Docs updated if CLI, safety defaults or architecture changed

## Notes for the reviewer

<!-- Anything subtle: trade-offs, known limitations of the approach, follow-ups. -->
