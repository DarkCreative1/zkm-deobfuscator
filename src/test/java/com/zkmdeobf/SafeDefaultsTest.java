package com.zkmdeobf;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Safe-default tests. A synthetic jar carries a {@code <clinit>} that sets a
 * marker system property; the tests prove that (a) the default configuration
 * never executes input-jar code and (b) the marker mechanism actually detects
 * execution when dynamic recovery is opted into.
 *
 * <p>Note what this does and does not show: it shows the tool does not load
 * input classes by default. It is not a claim that dynamic recovery is
 * sandboxed — it is not.
 */
class SafeDefaultsTest {

    private static final String MARKER = "zkm.test.marker";

    @TempDir
    Path dir;

    @BeforeEach
    @AfterEach
    void clearMarker() {
        System.clearProperty(MARKER);
        System.clearProperty("zkmdeobf.dyn");
    }

    @Test
    void defaultConfigIsStatic() {
        assertFalse(Config.defaults().dynamicRecovery());
        assertTrue(Config.defaults().rename());
        assertNull(Config.defaults().changelog());
    }

    @Test
    void legacyPropertiesDefaultToStatic() {
        assertFalse(Config.fromSystemProperties().dynamicRecovery(),
                "an unset zkmdeobf.dyn must mean static analysis");
        System.setProperty("zkmdeobf.dyn", "true");
        assertTrue(Config.fromSystemProperties().dynamicRecovery());
        System.setProperty("zkmdeobf.dyn", "false");
        assertFalse(Config.fromSystemProperties().dynamicRecovery());
    }

    @Test
    void pipelineWithDefaultConfigExecutesNoInputCode() throws Exception {
        Path jar = TestSupport.markerJar(dir, "marker/Pwn", MARKER, "executed");
        Pipeline.Result r = Pipeline.deobfuscateJar(jar.toString(), Config.defaults());
        assertTrue(r.verified(), r.verifyLog());
        assertNull(System.getProperty(MARKER),
                "static analysis must not run the input jar's class initializer");
    }

    @Test
    void dynamicRecoveryExecutesInputCodeWhenOptedIn() throws Exception {
        // Positive control: proves the marker detects execution and documents
        // exactly what --dyn does. Direct use of the execution boundary.
        Path jar = TestSupport.markerJar(dir, "marker/Pwn", MARKER, "executed");
        try (DynamicRecovery dyn = DynamicRecovery.create(jar)) {
            assertTrue(dyn != null);
            Class.forName("marker.Pwn", true, dyn);
        }
        assertEquals("executed", System.getProperty(MARKER),
                "dynamic recovery loads and initializes input classes");
    }

    @Test
    @SuppressWarnings("deprecation") // deliberately covers the legacy entry point
    void pipelineWithLegacyPropertyOptInStillWorks() throws Exception {
        // The deprecated property path must keep functioning for existing
        // API users who opt in explicitly.
        System.setProperty("zkmdeobf.dyn", "true");
        Path jar = TestSupport.markerJar(dir, "marker/Pwn", MARKER, "executed");
        Pipeline.Result r = Pipeline.deobfuscateJar(jar.toString());
        assertTrue(r.verified(), r.verifyLog());
    }
}
