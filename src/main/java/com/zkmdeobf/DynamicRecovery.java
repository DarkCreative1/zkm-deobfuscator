package com.zkmdeobf;

import org.objectweb.asm.Type;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.MethodNode;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * Execution-based recovery: loads the input jar into an isolated
 * {@link URLClassLoader} and reflectively invokes its static helpers to read
 * values that static analysis cannot recover.
 *
 * <p><b>Security boundary.</b> Every method here executes bytecode from the
 * input jar on the host JVM, including class initializers
 * ({@code Class.forName(name, true, ...)}). There is no sandbox, no
 * permission restriction and no resource limit beyond what the host JVM
 * applies. This class is instantiated only when the user explicitly opts in
 * ({@code --dyn} on the CLI, {@link Config#dynamicRecovery()} in the API).
 * All call sites must treat a {@code null} instance as "static analysis only".
 */
final class DynamicRecovery extends URLClassLoader {

    private DynamicRecovery(URL[] urls) {
        // Parent is the platform class loader, not the application class
        // loader: input-jar classes must not see the tool's own classes.
        super(urls, ClassLoader.getPlatformClassLoader());
    }

    /**
     * Creates a loader over {@code jar}, or {@code null} when the jar cannot
     * be turned into a URL. Callers must handle {@code null} as "dynamic
     * recovery unavailable" and fall back to static recovery.
     */
    static DynamicRecovery create(Path jar) {
        try {
            return new DynamicRecovery(new URL[]{jar.toUri().toURL()});
        } catch (Exception e) {
            return null;
        }
    }

    /** Reads a {@code String[]} static field, caching the array per field name. */
    String tableValue(ClassNode cn, Map<String, List<String>> cache, String field, int idx) {
        try {
            if (idx < 0) return null;
            List<String> arr = cache.get(field);
            if (arr == null) {
                Class<?> c = Class.forName(cn.name.replace('/', '.'), true, this);
                Field f = null;
                for (Field ff : c.getDeclaredFields())
                    if (ff.getName().equals(field) && ff.getType() == String[].class) f = ff;
                if (f == null) return null;
                f.setAccessible(true);
                String[] a = (String[]) f.get(null);
                if (a == null) return null;
                arr = Arrays.asList(a);
                cache.put(field, arr);
            }
            return idx < arr.size() ? arr.get(idx) : null;
        } catch (Throwable t) {
            return null;
        }
    }

    /** Reads a {@code String} static field. */
    String stringValue(ClassNode cn, String field) {
        try {
            Class<?> c = Class.forName(cn.name.replace('/', '.'), true, this);
            Field f = null;
            for (Field ff : c.getDeclaredFields())
                if (ff.getName().equals(field) && ff.getType() == String.class) f = ff;
            if (f == null) return null;
            f.setAccessible(true);
            return (String) f.get(null);
        } catch (Throwable t) {
            return null;
        }
    }

    /** Invokes an {@code (int, long)} static helper returning int or long. */
    Object invokeIntLong(ClassNode cn, MethodNode m, IntRecovery.Site s) {
        try {
            String tName = null, tDesc = null;
            if (s.invoke() instanceof org.objectweb.asm.tree.MethodInsnNode mi) {
                tName = mi.name;
                tDesc = mi.desc;
            }
            Class<?> c = Class.forName(cn.name.replace('/', '.'), true, this);
            for (Method m2 : c.getDeclaredMethods()) {
                if (!Modifier.isStatic(m2.getModifiers()) || m2.getParameterCount() != 2) continue;
                if (tName != null && (!m2.getName().equals(tName)
                        || !Type.getMethodDescriptor(m2).equals(tDesc))) continue;
                Class<?>[] p = m2.getParameterTypes();
                if (p[0] != int.class || p[1] != long.class) continue;
                boolean wantInt = m2.getReturnType() == int.class;
                boolean wantLong = m2.getReturnType() == long.class;
                if (!wantInt && !wantLong) continue;
                m2.setAccessible(true);
                return m2.invoke(null, s.arg(), s.key());
            }
        } catch (Throwable t) {
            // Dynamic recovery is best-effort: any failure falls back to static.
        }
        return null;
    }

    /** Invokes an {@code (II)/(III)} static helper returning String. */
    String invokeLookup(ClassNode cn, StringDecryptor.LookupSite s) {
        try {
            if (!(s.invoke() instanceof org.objectweb.asm.tree.MethodInsnNode mi)) return null;
            Class<?> c = Class.forName(cn.name.replace('/', '.'), true, this);
            for (Method m2 : c.getDeclaredMethods()) {
                if (!Modifier.isStatic(m2.getModifiers()) || !m2.getName().equals(mi.name)) continue;
                if (!Type.getMethodDescriptor(m2).equals(mi.desc)) continue;
                if (m2.getReturnType() != String.class) continue;
                Class<?>[] p = m2.getParameterTypes();
                m2.setAccessible(true);
                if (mi.desc.equals("(II)Ljava/lang/String;") && p.length == 2
                        && p[0] == int.class && p[1] == int.class) {
                    return (String) m2.invoke(null, s.encIdx(), s.key());
                }
                if (mi.desc.equals("(III)Ljava/lang/String;") && p.length == 3
                        && p[0] == int.class && p[1] == int.class && p[2] == int.class) {
                    // Third arg is a salt/nonce captured at the call site; never hardcode.
                    return (String) m2.invoke(null, s.encIdx(), s.key(), s.extra());
                }
            }
        } catch (Throwable t) {
            // fall back to static recovery
        }
        return null;
    }

    /** Invokes an {@code (int, long)} static helper returning String. */
    String invokeString(ClassNode cn, StringDecryptor.IJStringSite s) {
        try {
            String tName = null, tDesc = null;
            if (s.invoke() instanceof org.objectweb.asm.tree.MethodInsnNode mi) {
                tName = mi.name;
                tDesc = mi.desc;
            }
            Class<?> c = Class.forName(cn.name.replace('/', '.'), true, this);
            for (Method m2 : c.getDeclaredMethods()) {
                if (!Modifier.isStatic(m2.getModifiers()) || m2.getParameterCount() != 2) continue;
                if (tName != null && (!m2.getName().equals(tName)
                        || !Type.getMethodDescriptor(m2).equals(tDesc))) continue;
                Class<?>[] p = m2.getParameterTypes();
                if (p[0] != int.class || p[1] != long.class) continue;
                if (m2.getReturnType() != String.class) continue;
                m2.setAccessible(true);
                Object r = m2.invoke(null, s.arg(), s.key());
                return (String) r;
            }
        } catch (Throwable t) {
            // fall back to static recovery
        }
        return null;
    }
}
