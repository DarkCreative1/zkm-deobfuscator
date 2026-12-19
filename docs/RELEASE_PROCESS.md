# Release process

## Versioning

The project follows Semantic Versioning: `vMAJOR.MINOR.PATCH` tags.
- Patch: fixes, docs, CI, no behavior change.
- Minor: new features or behavior changes that are backward compatible for
  typical use (new CLI options, new recovery passes).
- Major: breaking changes (removed options, changed defaults that alter
  results for existing commands).

The project version lives in `gradle.properties` as the single source of
truth. The release workflow **validates** it instead of overriding it: the
publish job fails before building if `gradle.properties` disagrees with the
tag, or if `CHANGELOG.md` has no non-empty `## [X.Y.Z]` section for the
version being released (previously a missing section silently produced a
placeholder release description — that is now a hard error). Release notes are
extracted from that CHANGELOG section.

## Cutting a release

1. **Prepare.** Move `[Unreleased]` changes in `CHANGELOG.md` into a
   `## [X.Y.Z] - YYYY-MM-DD` section. Update `gradle.properties` to the new
   version. Update `README.md`'s "Current version" line and jar examples
   (the sync workflow also does this after publishing).
2. **Verify locally.**
   ```bash
   ./gradlew clean build fatJar smokeTestFatJar sbom -Pcoverage
   ./gradlew deobfuscateAll   # corpus jars must regenerate byte-identical
   sha256sum -c lib/SHA256SUMS
   ```
   Also confirm `gradle.properties` already says the new version and
   `CHANGELOG.md` has the `## [X.Y.Z]` section — the workflow fails otherwise.
3. **Tag and push.**
   ```bash
   git tag v1.1.0
   git push origin v1.1.0
   ```
   The `Release` workflow runs on `v*` tags only. It validates the tag format,
   aligns the project version, runs the full build + test suite + fat-jar
   smoke test + SBOM on JDK 17, re-runs the jar on JDK 21, generates SHA-256
   checksums, extracts the release notes from `CHANGELOG.md`, and only then
   publishes. **Publishing is gated on every verification step succeeding.**
4. **After publishing.** The `Sync README version` workflow opens a
   `docs: note release vX.Y.Z` commit on `main` updating the README version
   references. Release assets: the self-contained `-all.jar`, its `.sha256`,
   `sbom.spdx.json`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `README.md`.

## Release principles

- **Stable versioned releases only.** The workflow no longer force-moves a
  mutable `latest` tag or replaces a mutable release on every push to `main`.
  Existing published releases (including the historical `latest` release) are
  never modified or deleted, so their download counts are preserved.
- **Checksums ship with every release** (`*-all.jar.sha256`).
- **Release notes come from `CHANGELOG.md`**, not auto-generated commit lists.
- **No release without green verification**: tests, corpus byte-identity,
  fat-jar smoke test on two JDKs, vendored-checksum verification.

## Hotfixes

Branch from the released tag, cherry-pick the fix, tag `vX.Y.(Z+1)`, push the
tag. Do not re-tag or force-push existing tags.
