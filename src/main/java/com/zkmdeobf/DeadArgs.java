package com.zkmdeobf;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

import java.util.*;

/**
 * Removes the arguments ZKM manufactured for its obfuscation keys.
 *
 * <p>ZKM appends a {@code long} parameter to methods it hides a key in, and
 * boxes it into a packed {@code Object[]} when it packs arguments. Once the
 * string and integer sites are recovered, that parameter is never read any more
 * — but the caller still computes the whole seed chain to pass it, which leaves
 * a run of {@code ldc2_w ... lxor} behind a "finished" deobfuscation.</p>
 *
 * <p>This pass neutralises those arguments: where a callee never reads a
 * parameter (or never reads a packed element), the caller-side expression is
 * replaced by a default constant. Signatures stay untouched, so there is no
 * local renumbering, no polymorphism risk and no call-site rewriting; only the
 * now-dead computation disappears, and the ordinary dead-code passes clean up
 * whatever fed it.</p>
 *
 * <p>Nothing is touched unless the parameter is provably unread (its slots never
 * carry a load) and the expression being replaced is side-effect free.</p>
 */
public final class DeadArgs {
    private DeadArgs() {}

    private static final Set<String> BOXERS = Set.of("java/lang/Integer", "java/lang/Long",
            "java/lang/Float", "java/lang/Double", "java/lang/Boolean",
            "java/lang/Character", "java/lang/Byte", "java/lang/Short");

    private static final int MAX_BOXED_WINDOW = 64;

    /** @return number of call sites rewritten. */
    public static int neutralize(Map<String, ClassNode> classes) {
        Map<String, MethodNode> byKey = new LinkedHashMap<>();
        for (ClassNode cn : classes.values())
            for (MethodNode m : cn.methods) byKey.put(cn.name + "." + m.name + m.desc, m);

        Map<MethodNode, Set<Integer>> loaded = new IdentityHashMap<>();
        Map<MethodNode, Set<Integer>> packedIndex = new IdentityHashMap<>();
        for (MethodNode m : byKey.values()) {
            loaded.put(m, readSlots(m));
            packedIndex.put(m, packedReadIndexes(m));
        }

        int done = 0;
        for (ClassNode cn : classes.values()) {
            for (MethodNode m : cn.methods) {
                if (Rewriter.hasJsrRet(m)) continue;
                done += neutralizeMethod(cn, m, byKey, loaded, packedIndex, classes);
            }
        }
        return done;
    }

    private static int neutralizeMethod(ClassNode cn, MethodNode m, Map<String, MethodNode> byKey,
                                        Map<MethodNode, Set<Integer>> loaded,
                                        Map<MethodNode, Set<Integer>> packedIndex,
                                        Map<String, ClassNode> classes) {
        List<AbstractInsnNode> ins = ClassIO.list(m);
        int done = 0;
        for (AbstractInsnNode x : ins) {
            if (!(x instanceof MethodInsnNode mi)) continue;
            int op = x.getOpcode();
            if (op != Opcodes.INVOKESTATIC && op != Opcodes.INVOKEVIRTUAL
                    && op != Opcodes.INVOKEINTERFACE) continue;
            MethodNode target = byKey.get(mi.owner + "." + mi.name + mi.desc);
            if (target == null || target == m) continue;
            if (!analysable(target)) continue;
            // A virtual call reaches whatever the receiver turns out to be, so
            // an in-jar override may be the code that actually reads the
            // parameter. Only a declaration with no in-jar implementation can
            // be judged from its own body.
            if (op != Opcodes.INVOKESTATIC && hasInJarOverrides(classes, mi, byKey)) continue;

            // (a) plain arguments whose parameter the callee never loads
            Type[] ts = Type.getArgumentTypes(mi.desc);
            int slot = op == Opcodes.INVOKESTATIC ? 0 : 1;
            for (int i = 0; i < ts.length; i++) {
                int size = ts[i].getSize();
                if (unused(loaded.get(target), slot, size)) {
                    AbstractInsnNode lit = defaultFor(ts[i]);
                    if (lit != null && replaceArgument(m, mi, i, lit)) done++;
                }
                slot += size;
            }

            // (b) packed Object[] elements the callee never unpacks
            if (mi.desc.startsWith("([Ljava/lang/Object;)")) {
                Set<Integer> read = packedIndex.get(target);
                for (AbstractInsnNode b = m.instructions.getFirst(); b != null; b = b.getNext()) {
                    if (!(b instanceof MethodInsnNode bi)) continue;
                    if (!BOXERS.contains(bi.owner) || !bi.name.equals("valueOf")) continue;
                    if (!reaches(bi, mi)) continue;
                    int idx = boxedIndex(bi, mi);
                            if (idx < 0 || read.contains(idx)) continue;
                    AbstractInsnNode[] bounds = ConstEval.argBounds(m, bi, 0);
                    AbstractInsnNode lit = boxedDefault(bi);
                    if (lit != null && replaceRange(m, bounds, lit)) done++;
                }
            }
        }
        return done;
    }

    /** Replaces the expression pushing argument {@code arg} with a default. */
    private static boolean replaceArgument(MethodNode m, MethodInsnNode call, int arg,
                                           AbstractInsnNode lit) {
        return replaceRange(m, ConstEval.argBounds(m, call, arg), lit);
    }

    private static boolean replaceRange(MethodNode m, AbstractInsnNode[] bounds,
                                        AbstractInsnNode lit) {
        if (bounds == null || lit == null) return false;
        AbstractInsnNode first = bounds[0], last = bounds[1];
        if (first.getOpcode() < 0 || last.getOpcode() < 0) return false;
        // Already a single constant: the neutralisation has been applied, so
        // counting it again would make the cascade look like progress. The
        // constant is kept — it is the original program's own (dead) value,
        // and the corpus requires that faithfulness.
        if (first == last && isConstPush(first)) return false;

        Set<LabelNode> blocked = new HashSet<>(ClassIO.jumpTargets(m));
        if (m.tryCatchBlocks != null) for (TryCatchBlockNode t : m.tryCatchBlocks) {
            blocked.add(t.start);
            blocked.add(t.end);
            blocked.add(t.handler);
        }
        for (AbstractInsnNode x = first; x != null; x = x.getNext()) {
            if (x instanceof LabelNode && blocked.contains(x)) return false;
            if (x.getOpcode() >= 0 && !deletable(x)) return false;
            if (x == last) break;
            if (x.getNext() == null) return false;
        }
        m.instructions.insertBefore(first, lit);
        AbstractInsnNode x = first;
        while (true) {
            AbstractInsnNode nx = x.getNext();
            if (x.getOpcode() >= 0) m.instructions.remove(x);
            if (x == last) break;
            x = nx;
        }
        return true;
    }

    /**
     * Whether the callee's body can be used to decide what it reads. An
     * abstract or native method has no body here, and a virtual dispatch may
     * land on an implementation that does read the argument.
     */
    private static boolean analysable(MethodNode m) {
        if (m.instructions == null || m.instructions.size() == 0) return false;
        return (m.access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) == 0;
    }

    private static boolean hasInJarOverrides(Map<String, ClassNode> classes, MethodInsnNode mi,
                                             Map<String, MethodNode> byKey) {
        int n = 0;
        for (Map.Entry<String, MethodNode> e : byKey.entrySet()) {
            MethodNode cand = e.getValue();
            if (!cand.name.equals(mi.name) || !cand.desc.equals(mi.desc)) continue;
            if (!analysable(cand)) continue;
            n++;
        }
        // More than the single declaration means a subtype implements it.
        return n > 1;
    }

    /** Instructions that can be deleted without dropping observable behaviour. */
    private static boolean deletable(AbstractInsnNode x) {
        if (x instanceof LdcInsnNode || x instanceof IntInsnNode) return true;
        if (x instanceof VarInsnNode v) return isLoad(v.getOpcode());
        if (x instanceof MethodInsnNode mi) return BOXERS.contains(mi.owner) && mi.name.equals("valueOf");
        if (x instanceof TypeInsnNode t) {
            if (t.getOpcode() == Opcodes.CHECKCAST) return true;
            return t.getOpcode() == Opcodes.ANEWARRAY && t.desc.equals("java/lang/Object");
        }
        if (x instanceof InsnNode) {
            int op = x.getOpcode();
            if ((op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5)
                    || op == Opcodes.LCONST_0 || op == Opcodes.LCONST_1
                    || op == Opcodes.FCONST_0 || op == Opcodes.FCONST_1 || op == Opcodes.FCONST_2
                    || op == Opcodes.DCONST_0 || op == Opcodes.DCONST_1
                    || op == Opcodes.ACONST_NULL) return true;
            return switch (op) {
                case Opcodes.NOP, Opcodes.POP, Opcodes.POP2, Opcodes.DUP, Opcodes.DUP_X1,
                     Opcodes.DUP_X2, Opcodes.DUP2, Opcodes.DUP2_X1, Opcodes.DUP2_X2,
                     Opcodes.SWAP, Opcodes.ARRAYLENGTH, Opcodes.AASTORE,
                     Opcodes.IADD, Opcodes.ISUB, Opcodes.IMUL, Opcodes.IDIV, Opcodes.IREM,
                     Opcodes.IAND, Opcodes.IOR, Opcodes.IXOR, Opcodes.ISHL, Opcodes.ISHR,
                     Opcodes.IUSHR, Opcodes.INEG, Opcodes.I2B, Opcodes.I2C, Opcodes.I2S,
                     Opcodes.LADD, Opcodes.LSUB, Opcodes.LMUL, Opcodes.LDIV, Opcodes.LREM,
                     Opcodes.LAND, Opcodes.LOR, Opcodes.LXOR, Opcodes.LNEG,
                     Opcodes.I2L, Opcodes.I2F, Opcodes.I2D, Opcodes.L2I, Opcodes.L2F,
                     Opcodes.L2D, Opcodes.F2I, Opcodes.F2L, Opcodes.F2D -> true;
                default -> false;
            };
        }
        return false;
    }

    private static boolean isConstPush(AbstractInsnNode x) {
        int op = x.getOpcode();
        if (x instanceof LdcInsnNode || x instanceof IntInsnNode) return true;
        return (op >= Opcodes.ICONST_M1 && op <= Opcodes.ICONST_5)
                || op == Opcodes.LCONST_0 || op == Opcodes.LCONST_1
                || op == Opcodes.ACONST_NULL || op == Opcodes.FCONST_0
                || op == Opcodes.FCONST_1 || op == Opcodes.FCONST_2
                || op == Opcodes.DCONST_0 || op == Opcodes.DCONST_1;
    }

    private static boolean isLoad(int op) {
        return op == Opcodes.ILOAD || op == Opcodes.LLOAD || op == Opcodes.FLOAD
                || op == Opcodes.DLOAD || op == Opcodes.ALOAD;
    }

    private static boolean unused(Set<Integer> read, int slot, int words) {
        for (int i = 0; i < words; i++) if (read.contains(slot + i)) return false;
        return true;
    }

    private static Set<Integer> readSlots(MethodNode m) {
        Set<Integer> o = new HashSet<>();
        for (AbstractInsnNode n = m.instructions.getFirst(); n != null; n = n.getNext()) {
            if (n instanceof VarInsnNode v && isLoad(v.getOpcode())) o.add(v.var);
            else if (n instanceof IincInsnNode i) o.add(i.var);
        }
        return o;
    }

    /**
     * Array indices a packed method actually <em>uses</em>. The unpack pattern
     * being present is not enough: the slot it stores into may never be loaded,
     * in which case the element is dead and the caller may stop boxing it.
     */
    private static Set<Integer> packedReadIndexes(MethodNode m) {
        Set<Integer> o = new HashSet<>();
        Set<Integer> loaded = readSlots(m);
        for (int[] u : SeedResolver.packedLongUnpacks(m))
            if (loaded.contains(u[1])) o.add(u[0]);
        for (AbstractInsnNode n = m.instructions.getFirst(); n != null; n = n.getNext()) {
            if (n.getOpcode() != Opcodes.CHECKCAST) continue;
            AbstractInsnNode aaload = n.getPrevious();
            if (aaload == null || aaload.getOpcode() != Opcodes.AALOAD) continue;
            AbstractInsnNode idxNode = aaload.getPrevious();
            AbstractInsnNode dup = idxNode == null ? null : idxNode.getPrevious();
            if (dup == null || dup.getOpcode() != Opcodes.DUP) continue;
            Integer idx = ClassIO.constInt(idxNode);
            if (idx == null) continue;
            AbstractInsnNode st = n.getNext();
            while (st != null && (st instanceof LabelNode || st instanceof LineNumberNode
                    || st instanceof FrameNode)) st = st.getNext();
            if (st instanceof MethodInsnNode um
                    && um.owner.startsWith("java/lang/")
                    && um.name.endsWith("Value")) {
                st = st.getNext();
            }
            while (st != null && (st instanceof LabelNode || st instanceof LineNumberNode
                    || st instanceof FrameNode)) st = st.getNext();
            if (st instanceof VarInsnNode v && st.getOpcode() == Opcodes.ASTORE
                    && loaded.contains(v.var)) {
                o.add(idx);
            }
        }
        return o;
    }

    private static AbstractInsnNode defaultFor(Type t) {
        return switch (t.getSort()) {
            case Type.LONG -> new InsnNode(Opcodes.LCONST_0);
            case Type.DOUBLE -> new InsnNode(Opcodes.DCONST_0);
            case Type.FLOAT -> new InsnNode(Opcodes.FCONST_0);
            case Type.BOOLEAN, Type.CHAR, Type.BYTE, Type.SHORT, Type.INT ->
                    new InsnNode(Opcodes.ICONST_0);
            default -> new InsnNode(Opcodes.ACONST_NULL);
        };
    }

    private static AbstractInsnNode boxedDefault(MethodInsnNode valueOf) {
        return switch (valueOf.owner) {
            case "java/lang/Long" -> new InsnNode(Opcodes.LCONST_0);
            case "java/lang/Double" -> new InsnNode(Opcodes.DCONST_0);
            case "java/lang/Float" -> new InsnNode(Opcodes.FCONST_0);
            default -> new InsnNode(Opcodes.ICONST_0);
        };
    }

    /** The array index a boxed value is stored at, or -1 when not determined. */
    private static int boxedIndex(AbstractInsnNode valueOf, MethodInsnNode call) {
        for (AbstractInsnNode x = valueOf.getNext(); x != null && x != call; x = x.getNext()) {
            int op = x.getOpcode();
            if (op == Opcodes.SWAP) {
                AbstractInsnNode p = x.getPrevious();
                AbstractInsnNode a = x.getNext();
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

    /** Whether {@code from} feeds {@code to} without leaving the basic block. */
    private static boolean reaches(AbstractInsnNode from, AbstractInsnNode to) {
        for (AbstractInsnNode n = from.getNext(); n != null; n = n.getNext()) {
            if (n == to) return true;
            if (n instanceof LabelNode) return false;
            if (n instanceof JumpInsnNode || n instanceof TableSwitchInsnNode
                    || n instanceof LookupSwitchInsnNode) return false;
            if (n instanceof MethodInsnNode) return false;
        }
        return false;
    }

    /** Bounded window size for a boxed operand. */
    private static int maxBoxedWindow() {
        return MAX_BOXED_WINDOW;
    }
}
