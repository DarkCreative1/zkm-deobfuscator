# Limitations

Honest boundaries of the tool as of the current development state.

## Recovery limits

- **Exact member names require the ZKM changelog** (`--map`). Without it,
  names come from heuristics (`Renamer`, `SemanticRenamer`) and generated
  fallbacks; they are readable but not necessarily the originals.
- **Externally-threaded seeds stay opaque.** When a ZKM key enters the jar
  through a public entry point (a parameter whose value is only known at run
  time), the integer constants behind it cannot be recovered statically. These
  sites are counted in `int_unresolved` — a non-zero count is an honest signal
  that the jar is not fully clean, not a silent skip.
- **Static-only mode recovers less than `--dyn`.** Some string sites are only
  resolvable by executing the decryptor. With the safe default (static), such
  sites appear in `str_skipped`. This is the intended trade-off; use `--dyn`
  only on jars you trust.
- **`static final` constants inlined and deleted by ZKM** are not always
  recoverable.
- **Only Zelix KlassMaster is targeted.** Other obfuscators are out of scope.
  The tool does not detect whether an input is actually ZKM-protected, and its
  generic cleanup passes (dead-code removal, heuristic renaming) also apply to
  non-ZKM jars — keep a backup of the input.

## Verification limits

- Verification proves the output **parses, recomputes frames, and resolves
  in-jar references**. It does not prove semantic equivalence with the
  original program; subtle behavior changes (for example a wrongly recovered
  constant that still scores as printable text) are not detectable by
  bytecode verification. Cross-check important outputs by running them.
- References whose owner lies outside the jar are checked against the host
  JVM when possible; when the JVM cannot answer, the check is lenient
  (assumed present).

## Security limits

- `--dyn` and `--run` execute jar bytecode **without sandboxing**. Heap limits,
  timeouts and output caps bound resources; they do not isolate behavior.
- Execution details worth knowing:
  - The `--run` child JVM inherits your user privileges, environment
    variables and network access; `-Xmx512m` bounds only its heap.
  - The `--run` timeout destroys the **direct child only**. Grandchildren the
    child spawned are not tracked and may survive the timeout.
  - The 1 MiB console-output cap truncates what is *captured*; it does not
    stop the child, which keeps running until it exits or the timeout fires.
  - `--run` executes the **output** jar, so everything in "Verification
    limits" above applies to what it runs.
- Archive caps (64 MiB/entry, 512 MiB total, 200k entries) bound memory
  consumption; they are not a defense against every decompression-bomb variant
  (e.g., extreme compression ratios within the byte caps are accepted).

## Atomic-write fallback behavior

Output (and `--json` report) writing uses a temp file in the **same
directory** as the target, re-reads the temp file to prove it is well-formed,
and only then moves it over the target:

- Normally the move uses `ATOMIC_MOVE` + `REPLACE_EXISTING`, so readers see
  either the old or the new file, never a mix.
- If the filesystem rejects atomic moves (`AtomicMoveNotSupportedException`),
  the code falls back to a plain `REPLACE_EXISTING` move. The temp file is
  still complete and verified before the move, and is deleted on any failure —
  but the final move itself is then **not guaranteed atomic**: a OS crash in
  the middle of that move could leave the target inconsistent. This fallback
  is rare (the temp file lives in the same directory, so cross-device moves
  should not occur) but it is a real limitation, not a guarantee.
- A failed write never deletes or truncates a pre-existing target, and no
  `.tmp` files are left behind (covered by `AtomicOutputTest`).

## Platform limits

- Developed and tested on Temurin JDK 17/21, Windows and Ubuntu (CI). Other
  configurations are expected to work (pure Java 17, no native code) but are
  not continuously tested.
- The corpus covers ZKM 13.0.0 and 27.0.0 only.

## Known technical debt

- `AllTests` is still a monolithic class (wrapped by `RegressionCorpusTest`);
  splitting it into focused suites is on the roadmap.
- `Pipeline` retains static per-run caches; per-run context objects are
  planned.
- Some recovery passes still swallow exceptions silently as best-effort
  fallbacks; making them countable is planned.
- Large classes `MiniInterpreter` (~1900 lines), `Rewriter` (~1900) and
  `FlowSimplifier` (~1250) carry several responsibilities; split only when a
  clean seam exists.
