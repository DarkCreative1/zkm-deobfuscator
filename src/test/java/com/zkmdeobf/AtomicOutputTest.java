package com.zkmdeobf;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Atomic-output tests: a failed write must never destroy an existing target
 * or leave partial files behind.
 */
class AtomicOutputTest {

    @TempDir
    Path dir;

    @Test
    void writeJarAtomicCreatesNewFile() throws Exception {
        Path target = dir.resolve("new.jar");
        ClassIO.writeJarAtomic(target, Map.of("a/A.class", TestSupport.emptyClass("a/A")));
        assertTrue(Files.isRegularFile(target));
        assertEquals(1, ClassIO.readJar(target.toString()).size());
    }

    @Test
    void writeJarAtomicReplacesExistingFile() throws Exception {
        Path target = dir.resolve("existing.jar");
        Files.write(target, new byte[]{1, 2, 3});
        ClassIO.writeJarAtomic(target, Map.of("a/A.class", TestSupport.emptyClass("a/A")));
        assertEquals(1, ClassIO.readJar(target.toString()).size());
    }

    @Test
    void failedWriteLeavesTargetUntouchedAndNoTempFiles() throws Exception {
        // Target is a non-empty directory: the final move must fail.
        Path target = dir.resolve("taken");
        Files.createDirectories(target);
        Path keep = target.resolve("keep.txt");
        Files.writeString(keep, "precious");
        byte[] before = Files.readAllBytes(keep);

        assertThrows(IOException.class, () -> ClassIO.writeJarAtomic(target,
                Map.of("a/A.class", TestSupport.emptyClass("a/A"))));

        assertArrayEquals(before, Files.readAllBytes(keep), "existing content must survive");
        try (var stream = Files.list(dir)) {
            assertTrue(stream.noneMatch(p -> p.getFileName().toString().endsWith(".tmp")),
                    "no temporary file may be left behind");
        }
    }

    @Test
    void writeJarAtomicRejectsUnreadableResult() {
        // An entry whose bytes are not a valid zip member cannot occur here,
        // but a null entry value must fail cleanly without leaving a temp file.
        Path target = dir.resolve("null.jar");
        assertThrows(Exception.class, () -> ClassIO.writeJarAtomic(target,
                Map.of("a/A.class", null)));
        assertFalse(Files.exists(target));
        try (var stream = Files.list(dir)) {
            assertTrue(stream.noneMatch(p -> p.getFileName().toString().endsWith(".tmp")));
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }
}
