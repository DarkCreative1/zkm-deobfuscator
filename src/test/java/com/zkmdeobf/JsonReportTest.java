package com.zkmdeobf;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the optional {@code --json} machine-readable report.
 */
class JsonReportTest {

    @TempDir
    Path dir;

    @Test
    void successReportContainsResults() throws Exception {
        Path in = TestSupport.copyFixture("demo3D-obf.jar", dir);
        Path out = dir.resolve("out.jar");
        Path report = dir.resolve("report.json");
        TestSupport.CliResult r = TestSupport.runMain(120,
                in.toString(), "-o", out.toString(), "--json", report.toString());
        assertEquals(0, r.exitCode(), r.output());
        String json = Files.readString(report);
        assertTrue(json.contains("\"tool\":\"zkm-deobfuscator\""), json);
        assertTrue(json.contains("\"ok\":true"), json);
        assertTrue(json.contains("\"exitCode\":0"), json);
        assertTrue(json.contains("\"verified\":true"), json);
        assertTrue(json.contains("\"dynamicRecovery\":false"), json);
        assertTrue(json.contains("\"stats\":{"), json);
        assertTrue(json.contains("\"str_patched\":"), json);
        assertTrue(json.contains("\"error\":null"), json);
    }

    @Test
    void failureReportContainsError() throws Exception {
        Path report = dir.resolve("report.json");
        TestSupport.CliResult r = TestSupport.runMain(60,
                dir.resolve("missing.jar").toString(), "--json", report.toString());
        assertEquals(1, r.exitCode());
        String json = Files.readString(report);
        assertTrue(json.contains("\"ok\":false"), json);
        assertTrue(json.contains("\"exitCode\":1"), json);
        assertTrue(json.contains("\"error\":\""), json);
    }

    @Test
    void reportIsValidJson() throws Exception {
        Path in = TestSupport.copyFixture("demo3D-obf.jar", dir);
        Path report = dir.resolve("report.json");
        TestSupport.CliResult r = TestSupport.runMain(120,
                in.toString(), "-o", dir.resolve("out.jar").toString(),
                "--json", report.toString());
        assertEquals(0, r.exitCode(), r.output());
        // Parse with the JDK's own javascript-free check: the JSON must at
        // least be balanced and quoted correctly. (No JSON parser dependency
        // is added to the build for this.)
        String json = Files.readString(report).trim();
        assertTrue(json.startsWith("{") && json.endsWith("}"), json);
        int depth = 0;
        boolean inString = false, escaped = false;
        for (char c : json.toCharArray()) {
            if (escaped) { escaped = false; continue; }
            if (c == '\\' && inString) { escaped = true; continue; }
            if (c == '"') inString = !inString;
            else if (!inString && (c == '{' || c == '[')) depth++;
            else if (!inString && (c == '}' || c == ']')) depth--;
            assertTrue(depth >= 0, "unbalanced JSON: " + json);
        }
        assertEquals(0, depth, "unbalanced JSON: " + json);
        assertTrue(!inString, "unterminated string in JSON: " + json);
    }
}
