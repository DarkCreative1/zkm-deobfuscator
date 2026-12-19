package com.zkmdeobf;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CLI contract tests: help/version output, exit codes, safe defaults and the
 * input-protection rules. Each test runs the real {@code Main} in a
 * subprocess because the CLI exits with {@code System.exit}.
 */
class CliTest {

    @TempDir
    Path dir;

    @Test
    void bareCallShowsUsageAndExitsZero() throws Exception {
        TestSupport.CliResult r = TestSupport.runMain(60);
        assertEquals(0, r.exitCode());
        assertTrue(r.output().contains("USAGE"));
        assertTrue(r.output().contains("EXIT STATUS"));
        assertTrue(r.output().contains("--no-rename"));
        assertTrue(r.output().contains("--map"));
        assertTrue(r.output().contains("str_skipped"));
    }

    @Test
    void helpAndVersion() throws Exception {
        TestSupport.CliResult help = TestSupport.runMain(60, "--help");
        assertEquals(0, help.exitCode());
        assertTrue(help.output().contains("USAGE"));

        TestSupport.CliResult version = TestSupport.runMain(60, "--version");
        assertEquals(0, version.exitCode());
        assertTrue(version.output().startsWith("zkm-deobfuscator "));
        String v = version.output().trim();
        assertTrue(help.output().contains(v.substring("zkm-deobfuscator ".length())),
                "help screen shows the same version as --version");

        TestSupport.CliResult shortVersion = TestSupport.runMain(60, "-V");
        assertEquals(version.output(), shortVersion.output());
    }

    @Test
    void usageErrorsExitTwo() throws Exception {
        assertEquals(2, TestSupport.runMain(60, "--bogus").exitCode());
        assertEquals(2, TestSupport.runMain(60, "a.jar", "-o").exitCode());
        assertEquals(2, TestSupport.runMain(60, "a.jar", "--map").exitCode());
        assertEquals(2, TestSupport.runMain(60, "a.jar", "--run").exitCode());
        assertEquals(2, TestSupport.runMain(60, "a.jar", "--json").exitCode());
        assertEquals(2, TestSupport.runMain(60, "a.jar", "--run-timeout").exitCode());
        assertEquals(2, TestSupport.runMain(60, "a.jar", "--run-timeout", "abc").exitCode());
        assertEquals(2, TestSupport.runMain(60, "a.jar", "--run-timeout", "-5").exitCode());
        assertEquals(2, TestSupport.runMain(60, "a.jar", "b.jar").exitCode());
        assertEquals(2, TestSupport.runMain(60, "a.jar", "--run", "x.Y").exitCode());
    }

    @Test
    void missingInputExitsOneAndWritesNoOutput() throws Exception {
        Path out = dir.resolve("out.jar");
        TestSupport.CliResult r = TestSupport.runMain(60,
                dir.resolve("nope.jar").toString(), "-o", out.toString());
        assertEquals(1, r.exitCode());
        assertFalse(Files.exists(out), "no output file may be created for a missing input");
    }

    @Test
    void inputEqualToOutputIsRefused() throws Exception {
        Path jar = TestSupport.copyFixture("demo3D-obf.jar", dir);
        byte[] before = Files.readAllBytes(jar);
        TestSupport.CliResult r = TestSupport.runMain(60,
                jar.toString(), "-o", jar.toString());
        assertEquals(2, r.exitCode());
        assertEquals(before.length, Files.readAllBytes(jar).length);
        org.junit.jupiter.api.Assertions.assertArrayEquals(before, Files.readAllBytes(jar),
                "the input file must never be modified");
    }

    @Test
    void successfulRunWritesVerifiedOutput() throws Exception {
        Path in = TestSupport.copyFixture("demo3D-obf.jar", dir);
        Path out = dir.resolve("out.jar");
        TestSupport.CliResult r = TestSupport.runMain(120,
                in.toString(), "-o", out.toString());
        assertEquals(0, r.exitCode(), r.output());
        assertTrue(r.output().contains("verify: OK"), r.output());
        assertTrue(Files.isRegularFile(out) && Files.size(out) > 0);
        // The written jar re-reads cleanly.
        assertFalse(ClassIO.readJar(out.toString()).isEmpty());
    }

    @Test
    void staticAnalysisIsTheDefault() throws Exception {
        Path in = TestSupport.copyFixture("demo3D-obf.jar", dir);
        Path out = dir.resolve("out.jar");
        TestSupport.CliResult r = TestSupport.runMain(120, in.toString(), "-o", out.toString());
        assertEquals(0, r.exitCode(), r.output());
        assertFalse(r.output().contains("WARNING: --dyn"),
                "no dynamic-recovery warning may appear without --dyn");
    }

    @Test
    void dynOptInPrintsWarning() throws Exception {
        Path in = TestSupport.copyFixture("demo3D-obf.jar", dir);
        Path out = dir.resolve("out.jar");
        TestSupport.CliResult r = TestSupport.runMain(120,
                in.toString(), "-o", out.toString(), "--dyn");
        assertEquals(0, r.exitCode(), r.output());
        assertTrue(r.output().contains("WARNING: --dyn"), r.output());
        assertTrue(r.output().contains("not a sandbox"), r.output());
    }

    @Test
    void unwriteableOutputExitsOneWithoutPartialFile() throws Exception {
        Path in = TestSupport.copyFixture("demo3D-obf.jar", dir);
        // A non-empty directory as the output target makes the atomic move fail.
        Path outDir = dir.resolve("taken");
        Files.createDirectories(outDir);
        Files.writeString(outDir.resolve("keep.txt"), "x");
        TestSupport.CliResult r = TestSupport.runMain(120,
                in.toString(), "-o", outDir.toString());
        assertEquals(1, r.exitCode(), r.output());
        assertTrue(Files.exists(outDir.resolve("keep.txt")), "existing content must survive");
        try (var stream = Files.list(dir)) {
            assertTrue(stream.noneMatch(p -> p.getFileName().toString().endsWith(".tmp")),
                    "no temporary file may be left behind");
        }
    }
}
