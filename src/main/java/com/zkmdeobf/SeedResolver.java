package com.zkmdeobf;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

import java.util.*;

/**
 * Whole-program propagation of Zelix KlassMaster's per-method <em>seed</em>.
 *
 * <p>When ZKM encrypts integer constants it does not write the lookup key as a
 * literal. It picks one random {@code long} per method and rewrites every key as
 * {@code <literal> ^ seed}, then threads that seed through the call graph:</p>
 *
 * <pre>
 *   main:      ldc2_w 61728786122525L; lstore_1            // the seed
 *              lload_1; ldc2_w 140558238860720L; lxor      // derived seed
 *              ... Long.valueOf(derived); ... invoke z(Object[])
 *   z:         unpack Object[0] -&gt; long local
 *              lload local; ldc2_w 91777898656266L; lxor
 *              ... Long.valueOf(...); ... invoke d.g(Object[])
 *   d.g:       ... a(19834, 5336185372793131824L ^ seed)   // the lookup key
 * </pre>
 *
 * <p>Because the seed only ever reaches a method through a parameter, a
 * per-method analysis cannot resolve it and the constants stay opaque. In
 * practice every seed is one XOR chain rooted in a literal, so a fixed point
 * over the call graph recovers them.</p>
 *
 * <p>The analysis is deliberately conservative. A local is only reported when
 * <em>every</em> contributing source agrees on the same value; a method reached
 * with two different seeds, or from outside the jar, stays unknown and its call
 * sites keep being reported as unresolved.</p>
 */
public final class SeedResolver {
    private SeedResolver() {}

    private static final int MAX_ROUNDS = 8;

    /** methodKey to (local slot to constant value), only unambiguous entries. */
    public static Map<String, Map<Integer, Object>> resolve(Map<String, ClassNode> classes) {
        Map<String, MethodNode> byKey = new LinkedHashMap<>();
        Map<String, ClassNode> ownerOf = new LinkedHashMap<>();
        for (ClassNode cn : classes.values()) {
            for (MethodNode m : cn.methods) {
                String k = key(cn, m);
                byKey.put(k, m);
                ownerOf.put(k, cn);
            }
        }

        // Candidate values per (method, local). More than one candidate means the
        // seed is not unique and the entry is dropped.
        Map<String, Map<Integer, Set<Object>>> cand = new HashMap<>();
        for (Map.Entry<String, MethodNode> e : byKey.entrySet()) {
            MethodNode m = e.getValue();
            Map<Integer, Set<Object>> row = new LinkedHashMap<>();
            // Primitive parameters carry the seed, directly or packed into one.
            int slot = (m.access & Opcodes.ACC_STATIC) != 0 ? 0 : 1;
            for (Type t : Type.getArgumentTypes(m.desc)) {
                int s = t.getSort();
                if (s != Type.OBJECT && s != Type.ARRAY && s != Type.METHOD)
                    row.put(slot, new LinkedHashSet<>());
                slot += t.getSize();
            }
            // Packed Object[] prologue: element i unboxed into a long local.
            for (int[] u : packedLongUnpacks(m)) row.put(u[1], new LinkedHashSet<>());
            if (!row.isEmpty()) cand.put(e.getKey(), row);
        }

        Map<String, Map<Integer, Object>> env = new HashMap<>();
        boolean changed = true;
        for (int round = 0; round < MAX_ROUNDS && changed; round++) {
            changed = false;
            for (Map.Entry<String, MethodNode> e : byKey.entrySet()) {
                String mk = e.getKey();
                MethodNode m = e.getValue();
                ClassNode cn = ownerOf.get(mk);
                if (Rewriter.hasJsrRet(m)) continue;

                Map<Integer, Object> known = single(cand.get(mk));
                Map<Integer, Object> before = env.get(mk);
                if (!known.isEmpty() || before != null) {
                    Map<Integer, Object> merged = new LinkedHashMap<>();
                    if (before != null) merged.putAll(before);
                    merged.putAll(known);
                    if (before == null || !before.equals(merged)) {
                        env.put(mk, merged);
                        changed = true;
                    }
                }

                List<AbstractInsnNode> ins = ClassIO.list(m);
                Map<Integer, Object> locals = ConstEval.prefixLocals(m, ins, known);
                if (locals.isEmpty()) continue;
                for (AbstractInsnNode n : ins) {
                    if (!(n instanceof MethodInsnNode mi)) continue;
                    if (n.getOpcode() != Opcodes.INVOKESTATIC && n.getOpcode() != Opcodes.INVOKEVIRTUAL
                            && n.getOpcode() != Opcodes.INVOKEINTERFACE
                            && n.getOpcode() != Opcodes.INVOKESPECIAL) continue;
                    if (Rewriter.hasJsrRet(m)) continue;
                    for (String tk : targets(classes, byKey, ownerOf, cn, mi)) {
                        Map<Integer, Set<Object>> row = cand.get(tk);
                        if (row == null) continue;
                        if (propagate(m, ins, mi, locals, byKey.get(tk), row)) changed = true;
                    }
                }
            }
        }
        return env;
    }

    private static Map<Integer, Object> single(Map<Integer, Set<Object>> row) {
        Map<Integer, Object> o = new LinkedHashMap<>();
        if (row == null) return o;
        for (Map.Entry<Integer, Set<Object>> e : row.entrySet())
            if (e.getValue().size() == 1) o.put(e.getKey(), e.getValue().iterator().next());
        return o;
    }

    /**
     * Pushes the values this call passes into the callee's candidate sets.
     *
     * @return whether anything new was learned
     */
    private static boolean propagate(MethodNode m, List<AbstractInsnNode> ins, MethodInsnNode call,
                                     Map<Integer, Object> locals, MethodNode callee,
                                     Map<Integer, Set<Object>> row) {
        boolean changed = false;

        // (a) plain arguments, e.g. `new RangeDecoder(in, seed)`
        Type[] ts = Type.getArgumentTypes(call.desc);
        ConstEval.Args args = ConstEval.eval(m, call, locals);
        if (args != null) {
            int slot = call.getOpcode() == Opcodes.INVOKESTATIC ? 0 : 1;
            for (int i = 0; i < ts.length; i++) {
                Object v = args.values()[i];
                Set<Object> set = row.get(slot);
                if (v != ConstEval.UNK && v != null && set != null && set.add(v)) changed = true;
                slot += ts[i].getSize();
            }
        } else {
            int longArgs = 0;
            for (Type t : ts) if (t.getSort() == Type.LONG) longArgs++;
            if (longArgs == 1) {
                Object v = longPassed(m, call, locals);
                int slot = call.getOpcode() == Opcodes.INVOKESTATIC ? 0 : 1;
                for (Type t : ts) {
                    if (t.getSort() == Type.LONG) {
                        Set<Object> set = row.get(slot);
                        if (v instanceof Long lv && set != null && set.add(lv)) changed = true;
                    }
                    slot += t.getSize();
                }
            }
        }

        // (b) a long boxed into the packed Object[] argument
        List<int[]> unpacks = packedLongUnpacks(callee);
        if (unpacks.isEmpty()) return changed;
        List<long[]> boxed = boxedLongs(m, ins, call, locals);
        if (boxed.isEmpty()) return changed;
        for (int[] u : unpacks) {
            for (long[] b : boxed) {
                if (b[0] != u[0]) continue;              // array index must match
                Set<Object> set = row.get(u[1]);
                if (set != null && set.add(b[1])) changed = true;
            }
        }
        return changed;
    }

    /**
     * Longs boxed into the array argument of {@code call}, as
     * {@code {arrayIndex, value}} pairs. ZKM stores the boxed value and its
     * index with the usual DUP/SWAP plumbing, so the index is the constant
     * pushed right after {@code Long.valueOf} and used by the following
     * {@code AASTORE}.
     */
    private static List<long[]> boxedLongs(MethodNode m, List<AbstractInsnNode> ins,
                                           MethodInsnNode call,
                                           Map<Integer, Object> locals) {
        List<long[]> o = new ArrayList<>();
        Set<LabelNode> tgts = ClassIO.jumpTargets(m);
        for (int k = 0; k < ins.size(); k++) {
            AbstractInsnNode n = ins.get(k);
            if (!(n instanceof MethodInsnNode mi)) continue;
            if (!mi.owner.equals("java/lang/Long") || !mi.name.equals("valueOf")
                    || !mi.desc.equals("(J)Ljava/lang/Long;")) continue;
            if (!belongsTo(mi, call, tgts)) continue;
            Object v = longPassed(m, mi, locals);
            if (!(v instanceof Long value)) continue;
            int idx = boxedIndex(mi, call);
            if (idx < 0) continue;
            o.add(new long[]{idx, value});
        }
        return o;
    }

    /** The array index a boxed value is stored at, or -1 when not determined. */
    private static int boxedIndex(AbstractInsnNode valueOf, AbstractInsnNode call) {
        for (AbstractInsnNode x = nextReal(valueOf); x != null && x != call; x = nextReal(x)) {
            int op = x.getOpcode();
            if (op == Opcodes.SWAP) {
                AbstractInsnNode p = prevReal(x);
                AbstractInsnNode a = nextReal(x);
                Integer c = p == null ? null : ClassIO.constInt(p);
                if (c != null && a != null && a.getOpcode() == Opcodes.AASTORE) return c;
                return -1;
            }
            boolean plumbing = op == Opcodes.NOP || op == Opcodes.DUP || op == Opcodes.DUP_X1
                    || op == Opcodes.DUP_X2 || op == Opcodes.BIPUSH || op == Opcodes.SIPUSH
                    || (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5);
            if (!plumbing) return -1;
        }
        return -1;
    }

    /**
     * The long value a call consumes, when it can be traced.
     *
     * <p>ZKM pushes the value, then builds the array (or the other arguments)
     * on top of it with DUP/SWAP plumbing. The value therefore sits behind a
     * run of plumbing whose net stack effect the linear evaluator cannot model
     * for category-2 values, so the producer is located first and only the
     * expression itself is folded.</p>
     */
    private static Object longPassed(MethodNode m, AbstractInsnNode call,
                                     Map<Integer, Object> locals) {
        AbstractInsnNode p = prevReal(call);
        if (p == null) return null;
        if (isLongProducer(p)) return ConstEval.evalValue(m, p, 2, locals);
        // Skip the array-construction plumbing to reach the pushed value.
        for (AbstractInsnNode x = p; x != null; x = x.getPrevious()) {
            int op = x.getOpcode();
            if (op < 0) continue;
            if (isLongProducer(x)) return ConstEval.evalValue(m, x, 2, locals);
            if (!isPlumbing(x)) return null;
        }
        return null;
    }

    private static boolean isLongProducer(AbstractInsnNode x) {
        int op = x.getOpcode();
        if (op == Opcodes.LLOAD) return true;
        if (x instanceof LdcInsnNode l && l.cst instanceof Long) return true;
        return switch (op) {
            case Opcodes.LADD, Opcodes.LSUB, Opcodes.LMUL, Opcodes.LDIV, Opcodes.LREM,
                 Opcodes.LAND, Opcodes.LOR, Opcodes.LXOR, Opcodes.LNEG -> true;
            default -> false;
        };
    }

    /**
     * Stack shuffling, array construction and the boxing of the other packed
     * arguments: none of it consumes a long, so the search for the long operand
     * of {@code Long.valueOf} can step over it.
     */
    private static boolean isPlumbing(AbstractInsnNode x) {
        int op = x.getOpcode();
        if (x instanceof MethodInsnNode mi) {
            if (!mi.name.equals("valueOf")) return false;
            String o = mi.owner;
            return o.equals("java/lang/Integer") || o.equals("java/lang/Float")
                    || o.equals("java/lang/Double") || o.equals("java/lang/Boolean")
                    || o.equals("java/lang/Character") || o.equals("java/lang/Byte")
                    || o.equals("java/lang/Short");
        }
        return switch (op) {
            case Opcodes.NOP, Opcodes.POP, Opcodes.POP2,
                 Opcodes.DUP, Opcodes.DUP_X1, Opcodes.DUP_X2,
                 Opcodes.DUP2, Opcodes.DUP2_X1, Opcodes.DUP2_X2, Opcodes.SWAP,
                 Opcodes.AASTORE, Opcodes.ASTORE,
                 Opcodes.ILOAD, Opcodes.FLOAD, Opcodes.ALOAD,
                 Opcodes.ANEWARRAY, Opcodes.CHECKCAST,
                 Opcodes.ICONST_M1, Opcodes.ICONST_0, Opcodes.ICONST_1, Opcodes.ICONST_2,
                 Opcodes.ICONST_3, Opcodes.ICONST_4, Opcodes.ICONST_5,
                 Opcodes.BIPUSH, Opcodes.SIPUSH -> true;
            default -> false;
        };
    }

    /**
     * Whether {@code from} feeds {@code to} without leaving the basic block, so
     * a boxed value is not attributed to an unrelated later call.
     */
    private static boolean belongsTo(AbstractInsnNode from, AbstractInsnNode to,
                                     Set<LabelNode> tgts) {
        for (AbstractInsnNode n = from.getNext(); n != null; n = n.getNext()) {
            if (n == to) return true;
            if (n instanceof LabelNode l && tgts.contains(l)) return false;
            if (n instanceof JumpInsnNode || n instanceof TableSwitchInsnNode
                    || n instanceof LookupSwitchInsnNode) return false;
            if (n instanceof MethodInsnNode) return false;
        }
        return false;
    }

    private static AbstractInsnNode prevReal(AbstractInsnNode n) {
        AbstractInsnNode x = n.getPrevious();
        while (x != null && (x instanceof LabelNode || x instanceof LineNumberNode
                || x instanceof FrameNode)) x = x.getPrevious();
        return x;
    }

    /**
     * Methods this call can reach: the declared one plus, for a virtual call,
     * every in-jar override, because the seed is passed to whichever
     * implementation the receiver ends up being.
     */
    private static List<String> targets(Map<String, ClassNode> classes,
                                        Map<String, MethodNode> byKey,
                                        Map<String, ClassNode> ownerOf,
                                        ClassNode caller, MethodInsnNode mi) {
        String direct = mi.owner + "." + mi.name + mi.desc;
        if (!byKey.containsKey(direct)) {
            String decl = declaringOwner(classes, mi.owner, mi.name, mi.desc);
            if (decl == null) return List.of();
            direct = decl + "." + mi.name + mi.desc;
        }
        List<String> o = new ArrayList<>(List.of(direct));
        // Constructors and private methods are never overridden.
        if (mi.getOpcode() == Opcodes.INVOKESTATIC || mi.getOpcode() == Opcodes.INVOKESPECIAL) return o;
        for (Map.Entry<String, MethodNode> e : byKey.entrySet()) {
            MethodNode m = e.getValue();
            if (!m.name.equals(mi.name) || !m.desc.equals(mi.desc)) continue;
            if (e.getKey().equals(direct)) continue;
            ClassNode on = ownerOf.get(e.getKey());
            if (on == null || on == caller) continue;
            if (isSubtype(classes, on.name, mi.owner)) o.add(e.getKey());
        }
        return o;
    }

    private static String declaringOwner(Map<String, ClassNode> classes, String owner,
                                         String name, String desc) {
        Set<String> seen = new HashSet<>();
        String cur = owner;
        while (cur != null && seen.add(cur)) {
            ClassNode cn = classes.get(cur + ".class");
            if (cn == null) return null;
            for (MethodNode m : cn.methods)
                if (m.name.equals(name) && m.desc.equals(desc)) return cn.name;
            if (cn.interfaces != null) {
                for (String itf : cn.interfaces) {
                    ClassNode icn = classes.get(itf + ".class");
                    if (icn == null) continue;
                    for (MethodNode m : icn.methods)
                        if (m.name.equals(name) && m.desc.equals(desc)) return icn.name;
                }
            }
            cur = cn.superName;
        }
        return null;
    }

    private static boolean isSubtype(Map<String, ClassNode> classes, String sub, String sup) {
        Set<String> seen = new HashSet<>();
        Deque<String> q = new ArrayDeque<>();
        q.add(sub);
        while (!q.isEmpty()) {
            String cur = q.poll();
            if (cur == null || !seen.add(cur)) continue;
            if (cur.equals(sup)) return true;
            ClassNode cn = classes.get(cur + ".class");
            if (cn == null) continue;
            if (cn.superName != null) q.add(cn.superName);
            if (cn.interfaces != null) q.addAll(cn.interfaces);
        }
        return false;
    }

    /**
     * {@code ALOAD arr; DUP; <i>; AALOAD; CHECKCAST java/lang/Long;
     * Long.longValue(); LSTORE n} pairs, as {@code {arrayIndex, localSlot}}.
     */
    static List<int[]> packedLongUnpacks(MethodNode m) {
        List<int[]> o = new ArrayList<>();
        List<AbstractInsnNode> ins = ClassIO.list(m);
        for (int k = 0; k < ins.size(); k++) {
            AbstractInsnNode n = ins.get(k);
            if (n.getOpcode() != Opcodes.CHECKCAST || !(n instanceof TypeInsnNode t)) continue;
            if (!t.desc.equals("java/lang/Long")) continue;
            AbstractInsnNode aaload = prevReal(n);
            AbstractInsnNode idxNode = aaload == null ? null : prevReal(aaload);
            AbstractInsnNode dup = idxNode == null ? null : prevReal(idxNode);
            if (aaload == null || dup == null) continue;
            // ZKM chains the extractions with DUP, so the instruction before the
            // DUP is whatever kept the array alive, not necessarily an ALOAD.
            if (dup.getOpcode() != Opcodes.DUP
                    || aaload.getOpcode() != Opcodes.AALOAD) continue;
            Integer idx = ClassIO.constInt(idxNode);
            if (idx == null) continue;
            AbstractInsnNode unbox = nextReal(n);
            if (!(unbox instanceof MethodInsnNode um)
                    || !um.owner.equals("java/lang/Long") || !um.name.equals("longValue")) continue;
            AbstractInsnNode store = nextReal(unbox);
            if (store == null || store.getOpcode() != Opcodes.LSTORE
                    || !(store instanceof VarInsnNode v)) continue;
            o.add(new int[]{idx, v.var});
        }
        return o;
    }

    private static AbstractInsnNode nextReal(AbstractInsnNode n) {
        AbstractInsnNode x = n.getNext();
        while (x != null && (x instanceof LabelNode || x instanceof LineNumberNode
                || x instanceof FrameNode)) x = x.getNext();
        return x;
    }

    private static String key(ClassNode cn, MethodNode m) {
        return cn.name + "." + m.name + m.desc;
    }
}
