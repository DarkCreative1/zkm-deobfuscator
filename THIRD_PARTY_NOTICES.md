# Third-party notices

zkm-deobfuscator is licensed under the MIT license (see `LICENSE`). It bundles
or depends on the following third-party components.

## ASM 9.8 (bundled in the distributed fat jar)

- Files: `lib/asm-9.8.jar`, `lib/asm-tree-9.8.jar`, `lib/asm-commons-9.8.jar`
- Coordinate: `org.ow2.asm:asm:9.8`, `org.ow2.asm:asm-tree:9.8`,
  `org.ow2.asm:asm-commons:9.8` (vendored unmodified from Maven Central;
  SHA-256 in `lib/SHA256SUMS`)
- Copyright (c) OW2 Consortium, INRIA, and the ASM authors
- License: BSD 3-Clause. The full license text ships inside each jar
  (`META-INF/LICENSE.txt`) and is available at https://asm.ow2.io/license.html
- Website: https://asm.ow2.io/

## JUnit 5 (test-only, not bundled in the distributed jar)

- File: `lib/junit-platform-console-standalone-1.12.2.jar`
- Coordinate: `org.junit.platform:junit-platform-console-standalone:1.12.2`
  (vendored unmodified from Maven Central; SHA-256 in `lib/SHA256SUMS`)
- Copyright (c) the JUnit team
- License: Eclipse Public License 2.0. The jar bundles the JUnit Jupiter API
  and engine, the JUnit Platform, opentest4j and apiguardian; their license
  texts ship inside the jar.
- Website: https://junit.org/

## Zelix KlassMaster

Zelix KlassMaster is a commercial product of Zelix Pty Ltd. This project is
not affiliated with, endorsed by, or derived from Zelix Pty Ltd. No Zelix code
or data is distributed with this project; the bundled corpus consists of
first-party demo programs (sources in `corpus/src/`) protected with the user's
own ZKM scripts (`corpus/obfuscate/`).
