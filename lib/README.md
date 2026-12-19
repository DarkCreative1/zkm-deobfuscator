# Vendored dependencies

This project vendors its dependencies as plain jars in this directory so the
build works **fully offline** (no Maven repository access required). Every jar
is an unmodified artifact downloaded from Maven Central; `SHA256SUMS` records
the SHA-256 of each file as published by Maven Central, and CI verifies them
on every run (`sha256sum -c lib/SHA256SUMS`).

| file | coordinate | license | upstream |
| --- | --- | --- | --- |
| `asm-9.8.jar` | `org.ow2.asm:asm:9.8` | BSD-3-Clause | https://asm.ow2.io/ |
| `asm-tree-9.8.jar` | `org.ow2.asm:asm-tree:9.8` | BSD-3-Clause | https://asm.ow2.io/ |
| `asm-commons-9.8.jar` | `org.ow2.asm:asm-commons:9.8` | BSD-3-Clause | https://asm.ow2.io/ |
| `junit-platform-console-standalone-1.12.2.jar` | `org.junit.platform:junit-platform-console-standalone:1.12.2` | EPL-2.0 | https://junit.org/ |

Download URLs (Maven Central):

```text
https://repo1.maven.org/maven2/org/ow2/asm/asm/9.8/asm-9.8.jar
https://repo1.maven.org/maven2/org/ow2/asm/asm-tree/9.8/asm-tree-9.8.jar
https://repo1.maven.org/maven2/org/ow2/asm/asm-commons/9.8/asm-commons-9.8.jar
https://repo1.maven.org/maven2/org/junit/platform/junit-platform-console-standalone/1.12.2/junit-platform-console-standalone-1.12.2.jar
```

## License notes

- **ASM** is Copyright (c) OW2 Consortium and INRIA, licensed under the
  BSD 3-Clause license. The full license text ships inside each ASM jar
  (`META-INF/LICENSE.txt`); see also https://asm.ow2.io/license.html.
- **JUnit 5** is licensed under the Eclipse Public License 2.0. The
  console-standalone jar bundles the JUnit Jupiter API and engine, the JUnit
  Platform launcher and their dependencies (opentest4j, apiguardian); their
  license texts ship inside the jar. JUnit is a *test-only* dependency: it is
  not bundled into the distributed fat jar.

## Updating a vendored jar

1. Download the new artifact (and its `.sha256`) from Maven Central.
2. Verify the checksum, replace the jar, update `SHA256SUMS` and the table
   above.
3. Run `./gradlew build` and the corpus suite before committing.

Do not hand-modify vendored jars; if a patch is ever unavoidable, document it
here and in the commit message.
