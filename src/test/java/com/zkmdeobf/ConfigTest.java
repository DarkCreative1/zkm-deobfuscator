package com.zkmdeobf;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for the typed {@link Config} and its legacy property bridge.
 */
class ConfigTest {

    @AfterEach
    void clearProperties() {
        System.clearProperty("zkmdeobf.rename");
        System.clearProperty("zkmdeobf.dyn");
        System.clearProperty("zkmdeobf.changelog");
        System.clearProperty("zkmdeobf.debugWrite");
    }

    @Test
    void defaultsAreStaticWithRenaming() {
        Config c = Config.defaults();
        assertTrue(c.rename());
        assertFalse(c.dynamicRecovery());
        assertNull(c.changelog());
        assertFalse(c.debugWrite());
    }

    @Test
    void withersReturnNewInstances() {
        Config base = Config.defaults();
        Config renamed = base.withRename(false);
        assertFalse(renamed.rename());
        assertTrue(base.rename(), "the original instance must be unchanged");
        Config dyn = base.withDynamicRecovery(true);
        assertTrue(dyn.dynamicRecovery());
        assertFalse(base.dynamicRecovery());
        Config withMap = base.withChangelog(Path.of("map.txt"));
        assertEquals(Path.of("map.txt"), withMap.changelog());
        assertNull(base.changelog());
    }

    @Test
    void legacyPropertyBridge() {
        System.setProperty("zkmdeobf.rename", "false");
        System.setProperty("zkmdeobf.dyn", "true");
        System.setProperty("zkmdeobf.changelog", "build/map.txt");
        System.setProperty("zkmdeobf.debugWrite", "true");
        Config c = Config.fromSystemProperties();
        assertFalse(c.rename());
        assertTrue(c.dynamicRecovery());
        assertEquals(Path.of("build/map.txt"), c.changelog());
        assertTrue(c.debugWrite());
    }

    @Test
    void legacyPropertyBridgeDefaults() {
        Config c = Config.fromSystemProperties();
        assertTrue(c.rename(), "rename defaults to true");
        assertFalse(c.dynamicRecovery(), "dyn defaults to false (safe default)");
        assertNull(c.changelog());
        assertFalse(c.debugWrite());
    }
}
