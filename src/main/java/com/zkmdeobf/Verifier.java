package com.zkmdeobf;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.AbstractInsnNode;
import org.objectweb.asm.tree.ClassNode;
import org.objectweb.asm.tree.FieldInsnNode;
import org.objectweb.asm.tree.FieldNode;
import org.objectweb.asm.tree.MethodInsnNode;
import org.objectweb.asm.tree.MethodNode;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Output verification, kept separate from the transformation pipeline so the
 * checks applied before anything is written to disk stay auditable.
 *
 * <p>Two independent checks are performed on the in-memory output entries:
 * <ul>
 *   <li>{@link #verifyClasses(Map)} re-parses every class and recomputes its
 *       stack frames ({@code ClassWriter.COMPUTE_FRAMES});</li>
 *   <li>{@link #verifyReferences(Map)} resolves every in-jar method and field
 *       reference against the output hierarchy, asking the JVM when the
 *       hierarchy leaves the jar.</li>
 * </ul>
 */
final class Verifier {

    private Verifier() {}

    record Result(boolean ok, String log) {
        /** Original Pipeline semantics: reference failure fails an otherwise-OK run. */
        static Result combine(Result classes, Result refs) {
            if (classes.ok() && !refs.ok())
                return new Result(false, classes.log() + " | refs: " + refs.log());
            return classes;
        }
    }

    /**
     * Re-parses every class entry and recomputes frames. Fails when no class
     * is present or any class fails to parse or re-encode.
     */
    static Result verifyClasses(Map<String, byte[]> out) {
        int n = 0, fail = 0;
        String firstErr = "";
        for (Map.Entry<String, byte[]> en : out.entrySet()) {
            if (!en.getKey().endsWith(".class")) continue;
            n++;
            try {
                ClassNode cn = new ClassNode();
                new ClassReader(en.getValue()).accept(cn, 0);
                ClassIO.toBytes(cn);
            } catch (Throwable t) {
                fail++;
                if (firstErr.isEmpty()) firstErr = en.getKey() + ":" + t.getClass().getSimpleName();
            }
        }
        if (n == 0) return new Result(false, "no class entries");
        if (fail > 0) return new Result(false, fail + "/" + n + " frame errors (" + firstErr + ")");
        return new Result(true, n + " classes parse+frames OK");
    }

    /**
     * Resolves every method/field reference whose owner is inside the output
     * against the output class hierarchy.
     */
    static Result verifyReferences(Map<String, byte[]> out) {
        Map<String, ClassNode> cs = new LinkedHashMap<>();
        for (Map.Entry<String, byte[]> en : out.entrySet()) {
            if (!en.getKey().endsWith(".class")) continue;
            try {
                ClassNode cn = new ClassNode();
                new ClassReader(en.getValue()).accept(cn, 0);
                cs.put(cn.name, cn);
            } catch (Throwable t) {
                return new Result(false, "parse:" + en.getKey());
            }
        }
        int bad = 0;
        String first = "";
        for (ClassNode cn : cs.values()) {
            for (MethodNode m : cn.methods) {
                for (AbstractInsnNode n = m.instructions.getFirst(); n != null; n = n.getNext()) {
                    if (n instanceof MethodInsnNode mi) {
                        if (!cs.containsKey(mi.owner)) continue;
                        if (!memberExists(cs, mi.owner, mi.name, mi.desc)) {
                            bad++;
                            if (first.isEmpty())
                                first = cn.name + "." + m.name + " -> " + mi.owner + "." + mi.name + mi.desc;
                        }
                    } else if (n instanceof FieldInsnNode fi) {
                        if (!cs.containsKey(fi.owner)) continue;
                        if (!fieldExists(cs, fi.owner, fi.name)) {
                            bad++;
                            if (first.isEmpty())
                                first = cn.name + "." + m.name + " -> " + fi.owner + "." + fi.name;
                        }
                    }
                }
            }
        }
        if (bad > 0) return new Result(false, bad + " unresolved references (" + first + ")");
        return new Result(true, "references intact");
    }

    /**
     * Walks the in-jar hierarchy recursively; whenever the hierarchy leaves
     * the jar (superclass or superinterface outside the output) the JVM is
     * asked whether the member exists there. {@code null} from the JVM means
     * "cannot determine" and is treated as present, matching the historical
     * leniency for unknown external hierarchies.
     */
    private static boolean memberExists(Map<String, ClassNode> cs,
                                        String owner, String name, String desc) {
        return memberExists(cs, owner, name, desc, new HashSet<>());
    }

    private static boolean memberExists(Map<String, ClassNode> cs, String owner,
                                        String name, String desc, Set<String> seen) {
        if (owner == null || !seen.add(owner)) return false;
        ClassNode cn = cs.get(owner);
        if (cn == null) {
            // The hierarchy leaves the jar here. Treating that as "the member
            // probably lives outside" hides broken output: a callee whose
            // descriptor was restored while a caller kept the packed one
            // links fine but fails at run time. Ask the JVM instead.
            Boolean ext = externalMethod(owner, name, desc);
            return ext == null || ext;
        }
        for (MethodNode m : cn.methods)
            if (m.name.equals(name) && m.desc.equals(desc)) return true;
        if (cn.interfaces != null)
            for (String itf : cn.interfaces)
                if (memberExists(cs, itf, name, desc, seen)) return true;
        return memberExists(cs, cn.superName, name, desc, seen);
    }

    /** {@code null} when the class or the answer cannot be determined. */
    private static Boolean externalMethod(String owner, String name, String desc) {
        try {
            Class<?> c = Class.forName(owner.replace('/', '.'), false,
                    ClassLoader.getSystemClassLoader());
            java.lang.reflect.Method m = findMethod(c, name, desc, new HashSet<>());
            return m != null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static java.lang.reflect.Method findMethod(Class<?> c, String name, String desc,
                                                       Set<Class<?>> seen) {
        if (c == null || !seen.add(c)) return null;
        try {
            return c.getDeclaredMethod(name, paramTypes(desc));
        } catch (Throwable ignored) {
            // keep walking
        }
        for (Class<?> itf : c.getInterfaces()) {
            java.lang.reflect.Method m = findMethod(itf, name, desc, seen);
            if (m != null) return m;
        }
        return findMethod(c.getSuperclass(), name, desc, seen);
    }

    private static Class<?>[] paramTypes(String desc) throws ClassNotFoundException {
        Type[] ts = Type.getArgumentTypes(desc);
        Class<?>[] o = new Class<?>[ts.length];
        for (int i = 0; i < ts.length; i++) o[i] = classOf(ts[i]);
        return o;
    }

    private static Class<?> classOf(Type t) throws ClassNotFoundException {
        return switch (t.getSort()) {
            case Type.VOID -> void.class;
            case Type.BOOLEAN -> boolean.class;
            case Type.CHAR -> char.class;
            case Type.BYTE -> byte.class;
            case Type.SHORT -> short.class;
            case Type.INT -> int.class;
            case Type.FLOAT -> float.class;
            case Type.LONG -> long.class;
            case Type.DOUBLE -> double.class;
            default -> Class.forName(t.getClassName(), false, ClassLoader.getSystemClassLoader());
        };
    }

    /**
     * Same recursive walk for fields. External nodes keep the historical
     * leniency (assumed present): field descriptors carry no signature to
     * check reflectively with the same confidence as methods.
     */
    private static boolean fieldExists(Map<String, ClassNode> cs,
                                       String owner, String name) {
        return fieldExists(cs, owner, name, new HashSet<>());
    }

    private static boolean fieldExists(Map<String, ClassNode> cs, String owner,
                                       String name, Set<String> seen) {
        if (owner == null || !seen.add(owner)) return false;
        ClassNode cn = cs.get(owner);
        if (cn == null) return true;
        for (FieldNode f : cn.fields)
            if (f.name.equals(name)) return true;
        if (cn.interfaces != null)
            for (String itf : cn.interfaces)
                if (fieldExists(cs, itf, name, seen)) return true;
        return fieldExists(cs, cn.superName, name, seen);
    }
}
