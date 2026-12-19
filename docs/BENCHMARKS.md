# Benchmarks

All numbers on this page were **measured**, not estimated. Methodology and
machine details are given so the measurements can be reproduced.

## Environment

| item | value |
| --- | --- |
| CPU | AMD Ryzen 5 5600 (6 cores / 12 threads) |
| OS | Windows 11 (Git Bash) |
| JVM | Eclipse Temurin 21.0.12.1+1 |
| Heap | `-Xmx3g` for suite/CLI runs |
| Timer | Bash `time` builtin, wall-clock seconds, 5 repetitions per measurement |
| Memory | peak RSS sampled every 50 ms via PowerShell `Get-Process.WorkingSet64` |

Caveat: this is a shared desktop machine. A same-session control
re-measurement of the unmodified HEAD moved the suite median from 4.94 s to
5.60 s between two sessions (~13 % drift), so **only comparisons measured in
the same session are reliable**, and small deltas are within noise.

## Fixtures

- **Suite**: the full `AllTests` corpus suite (314 assertions, six corpus jars
  plus synthetic cases).
- **CLI run**: `corpus/jars/demo3-zkm27/obf.jar` (29 629 bytes, 9 classes,
  ZKM 27.0.0) with `--map corpus/changelogs/demo3-zkm27.txt`, output
  `deobf.jar` (11 233 bytes; the original is 11 540 bytes).
- **Startup**: `Main --version`.

## Results

### Suite (AllTests), wall-clock seconds, 5 runs

| state | runs | median |
| --- | --- | --- |
| HEAD (clean, session 1) | 5.336, 4.943, 4.928, 4.827, 5.022 | **4.94** |
| HEAD (clean, session 2 control) | 5.601, 5.604, 5.605, 5.574, 5.770 | **5.60** |
| working tree before optimization | 8.523, 8.185, 7.913, 8.060, 7.826 | **8.06** |
| working tree after optimization | 6.074, 6.117, 6.045, 6.148, 6.223 | **6.12** |

Peak RSS: 298.7 MiB (HEAD) vs 303.5 MiB (after) — within sampling noise.

### CLI run (demo3-zkm27), wall-clock seconds, 5 runs

| state | mode | median |
| --- | --- | --- |
| HEAD (session 1) | dynamic (old default) | **0.478** |
| HEAD (session 2 control) | dynamic (old default) | **0.566** |
| working tree before optimization | `--dyn` | **1.05** |
| working tree before optimization | static (new default) | **1.09** |
| working tree after optimization | `--dyn` | **0.67** |
| working tree after optimization | static (new default) | **0.66** |

Startup (`--version`): 0.060 s (HEAD) vs 0.064 s (after) — within noise.

## What changed and why

1. **The in-development algorithm work** (more aggressive branch folding,
   dead-store chain removal, a settle-until-stable cleanup cascade) does
   strictly more work per run. Measured in the same session, it moved the
   suite from 5.60 s to 8.06 s and the CLI run from 0.57 s to ~1.05 s.
2. **A profiled optimization recovered most of that.** JFR
   (`-XX:StartFlightRecording=settings=profile`) showed the top of the profile
   was `ClassIO.jumpInsnTargets` recomputing a full-method scan plus HashSet
   allocation **for every candidate branch instruction** inside
   `FlowSimplifier.foldKnownLocalBranches` and `rangeCleanJumpsOnly` — an
   O(n²) pattern. Both target sets are invariant within one pass (any fold
   breaks the loop immediately), so they are now computed once per pass.
   Result: suite 8.06 s → 6.12 s (-24 %), CLI `--dyn` 1.05 s → 0.67 s (-36 %),
   with the six corpus jars regenerating **byte-identical** (SHA-256 verified),
   proving the optimization is behavior-preserving.
3. **The production-readiness refactor itself** (typed `Config`, `Verifier`,
   `DynamicRecovery`, `ProcessRunner`, archive validation, atomic write) shows
   no measurable hot spots in the JFR profile. Its constant costs (entry-name
   validation per entry, one extra re-read of the output before the atomic
   move) are small and are the price of the safety guarantees.

## Reproducing

```bash
# suite (from the repository root, after ./gradlew compileTestJava)
CP="build/classes/java/main;build/classes/java/test;lib/asm-9.8.jar;lib/asm-tree-9.8.jar;lib/asm-commons-9.8.jar"
for i in 1 2 3 4 5; do time java -Xmx3g -cp "$CP" com.zkmdeobf.AllTests > /dev/null; done

# CLI run
CP2="build/classes/java/main;lib/asm-9.8.jar;lib/asm-tree-9.8.jar;lib/asm-commons-9.8.jar"
for i in 1 2 3 4 5; do
  time java -Xmx3g -cp "$CP2" com.zkmdeobf.Main \
    corpus/jars/demo3-zkm27/obf.jar -o /tmp/bench.jar \
    --map corpus/changelogs/demo3-zkm27.txt --dyn > /dev/null
done

# profile
java -XX:StartFlightRecording=filename=/tmp/profile.jfr,settings=profile \
  -Xmx3g -cp "$CP2" com.zkmdeobf.Main <args...>
jfr print --events jdk.ExecutionSample /tmp/profile.jfr
```

(On Linux/macOS use `:` as the classpath separator.)

## Known remaining hot spots

- `Renamer.reflectiveNames` re-scans all classes per call site in some phases.
- The dead-argument cascade in `Pipeline` alternates neutralisation and
  cleanup for up to 40 rounds; it stops when a full round changes nothing, but
  on adversarial input the round count is the main scaling factor.
- Whole-jar in-memory maps mean memory scales with jar size (bounded by the
  512 MiB archive cap).
