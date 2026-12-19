package com.zkmdeobf;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the historical AllTests assertion suite (the regression corpus) as a
 * subprocess so every existing assertion stays covered under standard
 * {@code ./gradlew test} execution. AllTests opts in to dynamic recovery
 * itself; every fixture it touches is first-party synthetic code.
 */
class RegressionCorpusTest {

    @Test
    void allTestsSuitePasses() throws Exception {
        String javaBin = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        List<String> cmd = new ArrayList<>();
        cmd.add(javaBin);
        cmd.add("-Xmx3g");
        // Instrument the subprocess too when coverage is enabled, so the
        // corpus suite's coverage appears in the JaCoCo report.
        String agent = TestSupport.jacocoAgentArg("alltests");
        if (agent != null) cmd.add(agent);
        cmd.add("-cp");
        cmd.add(TestSupport.testClasspath());
        cmd.add("com.zkmdeobf.AllTests");
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        Thread drain = new Thread(() -> {
            try (InputStream in = p.getInputStream()) {
                in.transferTo(buf);
            } catch (Exception ignored) {
            }
        });
        drain.setDaemon(true);
        drain.start();
        boolean done = p.waitFor(10, TimeUnit.MINUTES);
        if (!done) {
            p.destroyForcibly();
            throw new AssertionError("AllTests did not finish within 10 minutes");
        }
        drain.join(5000);
        String output = buf.toString(StandardCharsets.UTF_8);
        assertEquals(0, p.exitValue(), () -> "AllTests failed. Tail of output:\n"
                + output.substring(Math.max(0, output.length() - 4000)));
        assertTrue(output.contains("ALL JAVA TESTS PASSED"),
                "expected the success marker in the AllTests output");
    }
}
