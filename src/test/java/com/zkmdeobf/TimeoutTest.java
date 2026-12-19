package com.zkmdeobf;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Timeout and subprocess-limit tests for {@code --run}. The child jar is a
 * synthetic sleeper built with ASM; no third-party code is involved.
 */
class TimeoutTest {

    @TempDir
    Path dir;

    @Test
    void runTimeoutExitsNonzero() throws Exception {
        Path sleeper = TestSupport.sleeperJar(dir, "sleeper/Sleep");
        Path out = dir.resolve("out.jar");
        long start = System.nanoTime();
        TestSupport.CliResult r = TestSupport.runMain(120,
                sleeper.toString(), "-o", out.toString(),
                "--run", "sleeper.Sleep", "--run-timeout", "2");
        long elapsedSeconds = (System.nanoTime() - start) / 1_000_000_000L;
        assertEquals(1, r.exitCode(),
                "a --run timeout must produce a nonzero exit code\n" + r.output());
        assertTrue(r.output().contains("timeout"), r.output());
        assertTrue(elapsedSeconds < 60,
                "the timeout must actually bound the run, took " + elapsedSeconds + "s");
    }

    @Test
    void runFailureExitsNonzero() throws Exception {
        Path in = TestSupport.copyFixture("demo3D-obf.jar", dir);
        Path out = dir.resolve("out.jar");
        TestSupport.CliResult r = TestSupport.runMain(120,
                in.toString(), "-o", out.toString(),
                "--run", "no.such.Main", "--run-timeout", "30");
        assertEquals(1, r.exitCode(), r.output());
        assertTrue(r.output().contains("run: FAIL"), r.output());
    }

    @Test
    void runSuccessExitsZero() throws Exception {
        // demo1's obfuscated jar keeps a runnable entry point after
        // deobfuscation; the corpus suite asserts the same end to end.
        Path in = TestSupport.copyFixture("demo.jar", dir);
        Path out = dir.resolve("out.jar");
        TestSupport.CliResult r = TestSupport.runMain(120,
                in.toString(), "-o", out.toString(), "--run", "com.demo.Main");
        assertEquals(0, r.exitCode(), r.output());
        assertTrue(r.output().contains("run: OK"), r.output());
    }
}
