package com.zkmdeobf;

import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;
import org.objectweb.asm.tree.*;

import java.util.*;

/**
 * Constant-expression evaluation for obfuscated call sites.
 *
 * <p>Zelix KlassMaster rewrites the literal arguments of its own helper calls
 * into arithmetic expressions before pushing them. A typical ZKM 27 build
 * turns {@code decrypt(-1516143073, 1516143537)} into</p>
 *
 * <pre>
 *   ldc    -1516086690
 *   sipush -9153
 *   i2c
 *   ineg
 *   iadd
 * </pre>
 *
 * <p>and turns {@code lookup(16653, 5303254598449615218L ^ seed)} into
 * {@code sipush 16653; ldc2_w 5303254598449615218L; lload_2; lxor}. A call
 * site whose operands are not plain literals is invisible to the pattern
 * matchers that look at the two or three instructions in front of the
 * {@code INVOKESTATIC}, which is why such jars were left half decrypted.</p>
 *
 * <p>This class folds those windows back into constants. It is deliberately
 * conservative: it never guesses. Every value it cannot prove is reported as
 * {@link #UNK} and the caller decides what to do about it.</p>
 */
public final class ConstEval {
    private ConstEval() {}

    /**
     * Upper bound on the instructions a single argument window may span. ZKM
     * windows are a handful of instructions; anything larger is not the shape
     * this evaluator understands and folding it would be guesswork.
     */
    private static final int MAX_WINDOW = 256;

    /** Marker for "value is not statically known". */
    public static final Object UNK = new Object() {
        @Override public String toString() { return "?"; }
    };

    /**
     * Evaluated arguments of one call site.
     *
     * @param values one entry per argument, each an {@code Integer}, {@code Long},
     *               {@code Float}, {@code Double}, {@code String} or {@link #UNK}
     * @param start  first real instruction of the argument window; deleting
     *               {@code [start, invoke)} replaces the whole push sequence
     * @param loads  local slot each argument was loaded from, or -1 when the
     *               argument does not read a local (used to group sites that
     *               share one obfuscation seed)
     */
    public record Args(Object[] values, AbstractInsnNode start, int[] loads) {
        public boolean allKnown() {
            for (Object v : values) if (v == UNK) return false;
            return true;
        }
    }

    /**
     * Evaluates the arguments pushed for the call at {@code invoke}.
     *
     * @return {@code null} when the argument window is not straight-line code
     *         (a jump target or an unanalysable instruction sits inside it)
     */
    public static Args eval(MethodNode m, AbstractInsnNode invoke, int nArgs) {
        return eval(m, invoke, nArgs, nArgs, null);
    }

    /** Convenience overload that derives the argument count and word sizes. */
    public static Args eval(MethodNode m, MethodInsnNode invoke) {
        return eval(m, invoke, null);
    }

    /**
     * Same, with a pre-computed environment for locals whose value is not
     * visible in the method body (ZKM threads its seed through parameters, so
     * the value only exists once the caller is known).
     *
     * @param seedLocals local slot to value, or {@code null}
     */
    public static Args eval(MethodNode m, MethodInsnNode invoke, Map<Integer, Object> seedLocals) {
        Type[] ts = Type.getArgumentTypes(invoke.desc);
        int[] words = new int[ts.length];
        int total = 0;
        for (int i = 0; i < ts.length; i++) {
            words[i] = ts[i].getSize();
            total += words[i];
        }
        return eval(m, (AbstractInsnNode) invoke, ts.length, total, words, seedLocals);
    }

    public static Args eval(MethodNode m, AbstractInsnNode invoke, int nArgs, int argWords) {
        return eval(m, invoke, nArgs, argWords, null);
    }

    private static Args eval(MethodNode m, AbstractInsnNode invoke, int nArgs, int argWords,
                             Map<Integer, Object> seedLocals) {
        int[] words = new int[nArgs];
        Arrays.fill(words, 1);
        return eval(m, invoke, nArgs, argWords, words, seedLocals);
    }

    private static Args eval(MethodNode m, AbstractInsnNode invoke, int nArgs, int argWords,
                             int[] perArgWords, Map<Integer, Object> seedLocals) {
        if (nArgs <= 0) return null;
        List<AbstractInsnNode> ins = ClassIO.list(m);
        int idx = ins.indexOf(invoke);
        if (idx < 0) return null;

        // Stack accounting is in words (a long argument occupies two), so a
        // (IJ) call needs three words of window even though it has two values.
        List<AbstractInsnNode> window = new ArrayList<>();
        int need = argWords;
        for (int k = idx - 1; k >= 0; k--) {
            AbstractInsnNode x = ins.get(k);
            if (isPseudo(x)) continue;
            if (window.size() >= MAX_WINDOW) return null;
            int[] ss = Rewriter.stackSizes(x);
            if (ss == null) return null;
            window.add(0, x);
            need = need - ss[1] + ss[0];
            if (need <= 0) break;
        }
        if (need != 0 || window.isEmpty()) return null;
        if (!selfContained(window)) return null;

        // A jump target or an exception boundary inside the window means
        // control flow can enter or leave mid-expression: refuse to fold it.
        Set<LabelNode> bounds = new HashSet<>(ClassIO.jumpTargets(m));
        if (m.tryCatchBlocks != null) for (TryCatchBlockNode t : m.tryCatchBlocks) {
            bounds.add(t.start);
            bounds.add(t.end);
            bounds.add(t.handler);
        }
        for (AbstractInsnNode x = window.get(0); x != null && x != invoke; x = x.getNext()) {
            if (x instanceof LabelNode l && bounds.contains(l)) return null;
        }

        Map<Integer, Object> locals = prefixLocals(m, ins, seedLocals);
        Deque<Object> st = new ArrayDeque<>();
        Deque<Integer> src = new ArrayDeque<>();
        Deque<Integer> sz = new ArrayDeque<>();
        for (AbstractInsnNode x : window) {
            if (!step(x, st, src, sz, locals, seedLocals, null)) return null;
        }
        if (st.size() < nArgs) return null;

        Object[] vals = new Object[nArgs];
        int[] loadSlots = new int[nArgs];
        List<Object> lst = new ArrayList<>(st);
        List<Integer> lsrc = new ArrayList<>(src);
        for (int i = 0; i < nArgs; i++) {
            vals[nArgs - 1 - i] = lst.get(i);
            loadSlots[nArgs - 1 - i] = lsrc.get(i);
        }

        // Locate the sub-window that produces each argument so the caller can
        // ask "which local carries the seed for this site".
        int[][] spans = argSpans(window, perArgWords);
        for (int i = 0; i < nArgs; i++) {
            if (loadSlots[i] >= 0) continue;
            for (int k = spans[i][1] - 1; k >= spans[i][0]; k--) {
                AbstractInsnNode x = window.get(k);
                if (x instanceof VarInsnNode v
                        && (x.getOpcode() == Opcodes.LLOAD || x.getOpcode() == Opcodes.ILOAD)) {
                    loadSlots[i] = v.var;
                    break;
                }
            }
        }
        AbstractInsnNode start = null;
        for (AbstractInsnNode x : window) {
            if (!isPseudo(x)) { start = x; break; }
        }
        if (start == null) return null;
        return new Args(vals, start, loadSlots);
    }

    /** {@code [start, end)} index range inside {@code window} producing argument {@code i}. */
    private static int[][] argSpans(List<AbstractInsnNode> window, int[] perArgWords) {
        int[][] spans = new int[perArgWords.length][2];
        int pos = window.size() - 1;
        for (int i = perArgWords.length - 1; i >= 0; i--) {
            int need = perArgWords[i];
            int k = pos;
            while (k >= 0 && need > 0) {
                int[] ss = Rewriter.stackSizes(window.get(k));
                if (ss == null) break;
                need = need - ss[1] + ss[0];
                k--;
            }
            spans[i][0] = Math.max(k + 1, 0);
            spans[i][1] = pos + 1;
            pos = k;
        }
        return spans;
    }

    /**
     * Whether the window produces everything it consumes. Without this the
     * backward walk can stop in the middle of an expression and borrow a value
     * from below, which would fold to a wrong constant.
     */
    private static boolean selfContained(List<AbstractInsnNode> window) {
        int depth = 0;
        for (AbstractInsnNode x : window) {
            int[] ss = Rewriter.stackSizes(x);
            if (ss == null) return false;
            depth -= ss[0];
            if (depth < 0) return false;
            depth += ss[1];
        }
        return true;
    }

    private static final Map<MethodNode, Set<Integer>> STORE_CACHE =
            java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());

    private static Set<Integer> multiStoreSlots(MethodNode m, List<AbstractInsnNode> ins) {
        Set<Integer> cached = STORE_CACHE.get(m);
        if (cached != null) return cached;
        Set<Integer> o = computeMultiStoreSlots(ins);
        if (STORE_CACHE.size() > 100_000) STORE_CACHE.clear();
        STORE_CACHE.put(m, o);
        return o;
    }

    private static Set<Integer> computeMultiStoreSlots(List<AbstractInsnNode> ins) {
        Map<Integer, Integer> counts = new HashMap<>();
        for (AbstractInsnNode n : ins) {
            if (!(n instanceof VarInsnNode v)) continue;
            switch (v.getOpcode()) {
                case Opcodes.ISTORE, Opcodes.LSTORE, Opcodes.FSTORE,
                     Opcodes.DSTORE, Opcodes.ASTORE -> counts.merge(v.var, 1, Integer::sum);
                default -> { }
            }
        }
        Set<Integer> o = new HashSet<>();
        for (Map.Entry<Integer, Integer> e : counts.entrySet())
            if (e.getValue() > 1) o.add(e.getKey());
        return o;
    }

    static boolean isPseudo(AbstractInsnNode n) {
        return n instanceof LabelNode || n instanceof LineNumberNode || n instanceof FrameNode;
    }

    public static Map<Integer, Object> prefixLocals(MethodNode m, List<AbstractInsnNode> ins) {
        return prefixLocals(m, ins, null);
    }

    /**
     * Linear prefix simulation: walks the method from its first instruction and
     * records every local whose value is provably constant. The walk stops at
     * the first jump target, branch, switch or return, because past such a point
     * the stack model is no longer trustworthy. Instructions that cannot be
     * evaluated are tolerated: they push {@link #UNK} so the walk can continue.
     *
     * @param entry values known before the first instruction, or {@code null}
     */
    public static Map<Integer, Object> prefixLocals(MethodNode m, List<AbstractInsnNode> ins,
                                                    Map<Integer, Object> entry) {
        Map<Integer, Object> locals = new HashMap<>();
        if (entry != null) locals.putAll(entry);
        // A local written more than once may hold a different value by the time
        // a call site runs, so its prologue value must not be trusted.
        Set<Integer> multi = multiStoreSlots(m, ins);
        if (!multi.isEmpty()) locals.keySet().removeAll(multi);
        Set<LabelNode> tgts = ClassIO.jumpTargets(m);
        Deque<Object> st = new ArrayDeque<>();
        Deque<Integer> src = new ArrayDeque<>();
        Deque<Integer> sz = new ArrayDeque<>();
        for (AbstractInsnNode n : ins) {
            if (n instanceof LabelNode l && tgts.contains(l)) break;
            if (n instanceof LineNumberNode || n instanceof FrameNode) continue;
            if (n instanceof JumpInsnNode || n instanceof TableSwitchInsnNode
                    || n instanceof LookupSwitchInsnNode || n instanceof IincInsnNode) break;
            int op = n.getOpcode();
            if (op == Opcodes.RETURN || op == Opcodes.ATHROW
                    || (op >= Opcodes.IRETURN && op <= Opcodes.ARETURN)) break;
            if (!step(n, st, src, sz, locals, entry, multi)) break;
        }
        return locals;
    }

    private static boolean step(AbstractInsnNode x, Deque<Object> st, Deque<Integer> src,
                                Deque<Integer> sz, Map<Integer, Object> locals,
                                Map<Integer, Object> entry, Set<Integer> blocked) {
        try {
            return step0(x, st, src, sz, locals, entry, blocked);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static boolean step0(AbstractInsnNode x, Deque<Object> st, Deque<Integer> src,
                                 Deque<Integer> sz, Map<Integer, Object> locals,
                                 Map<Integer, Object> entry, Set<Integer> blocked) {
        int op = x.getOpcode();
        switch (op) {
            case Opcodes.NOP -> { return true; }
            case Opcodes.ICONST_M1 -> push(st, src, sz, -1, -1);
            case Opcodes.ICONST_0 -> push(st, src, sz, 0, -1);
            case Opcodes.ICONST_1 -> push(st, src, sz, 1, -1);
            case Opcodes.ICONST_2 -> push(st, src, sz, 2, -1);
            case Opcodes.ICONST_3 -> push(st, src, sz, 3, -1);
            case Opcodes.ICONST_4 -> push(st, src, sz, 4, -1);
            case Opcodes.ICONST_5 -> push(st, src, sz, 5, -1);
            case Opcodes.LCONST_0 -> push(st, src, sz, 0L, -1);
            case Opcodes.LCONST_1 -> push(st, src, sz, 1L, -1);
            case Opcodes.FCONST_0 -> push(st, src, sz, 0f, -1);
            case Opcodes.FCONST_1 -> push(st, src, sz, 1f, -1);
            case Opcodes.FCONST_2 -> push(st, src, sz, 2f, -1);
            case Opcodes.DCONST_0 -> push(st, src, sz, 0d, -1);
            case Opcodes.DCONST_1 -> push(st, src, sz, 1d, -1);
            case Opcodes.ACONST_NULL -> push(st, src, sz, UNK, -1);
            case Opcodes.BIPUSH, Opcodes.SIPUSH -> push(st, src, sz, ((IntInsnNode) x).operand, -1);
            case Opcodes.LDC -> push(st, src, sz, ((LdcInsnNode) x).cst, -1);
            case Opcodes.ILOAD, Opcodes.LLOAD -> {
                int v = ((VarInsnNode) x).var;
                Object c = locals.get(v);
                push(st, src, sz, c == null ? UNK : c, v, op == Opcodes.LLOAD ? 2 : 1);
            }
            case Opcodes.FLOAD, Opcodes.DLOAD, Opcodes.ALOAD -> {
                int v = ((VarInsnNode) x).var;
                Object c = locals.get(v);
                push(st, src, sz, c == null ? UNK : c, v, op == Opcodes.DLOAD ? 2 : 1);
            }
            case Opcodes.ISTORE, Opcodes.FSTORE, Opcodes.ASTORE, Opcodes.LSTORE, Opcodes.DSTORE -> {
                Object v = st.pop();
                src.pop();
                sz.pop();
                int slot = ((VarInsnNode) x).var;
                if (blocked != null && blocked.contains(slot)) { locals.remove(slot); return true; }
                // A value the caller supplied is not invalidated by an opaque
                // producer: ZKM writes its seed once, in the method prologue,
                // through an unboxing sequence this evaluator cannot see into.
                if (v == UNK && entry != null && entry.containsKey(slot)) return true;
                locals.put(slot, v);
            }
            case Opcodes.POP -> { st.pop(); src.pop(); sz.pop(); }
            case Opcodes.POP2 -> {
                // Form 2 pops one category-2 value, form 1 two category-1 values.
                if (sz.peek() == 2) { st.pop(); src.pop(); sz.pop(); }
                else { st.pop(); src.pop(); sz.pop(); st.pop(); src.pop(); sz.pop(); }
            }
            case Opcodes.DUP -> dup1(st, src, sz);
            case Opcodes.DUP2 -> dup2(st, src, sz);
            case Opcodes.DUP_X1 -> dupX1(st, src, sz);
            case Opcodes.DUP_X2 -> dupX2(st, src, sz);
            case Opcodes.DUP2_X1 -> dup2X1(st, src, sz);
            case Opcodes.DUP2_X2 -> dup2X2(st, src, sz);
            case Opcodes.SWAP -> {
                Object a = st.pop(); int sa = src.pop(); sz.pop();
                Object b = st.pop(); int sb = src.pop(); sz.pop();
                push(st, src, sz, a, sa, 1); push(st, src, sz, b, sb, 1);
            }
            case Opcodes.I2C -> unary(st, src, sz, v -> (int) (char) ((Integer) v & 0xFFFF));
            case Opcodes.I2B -> unary(st, src, sz, v -> (int) (byte) (int) (Integer) v);
            case Opcodes.I2S -> unary(st, src, sz, v -> (int) (short) (int) (Integer) v);
            case Opcodes.I2L -> unary(st, src, sz, v -> (long) (Integer) v);
            case Opcodes.I2F -> unary(st, src, sz, v -> (float) (Integer) v);
            case Opcodes.I2D -> unary(st, src, sz, v -> (double) (Integer) v);
            case Opcodes.L2I -> unary(st, src, sz, v -> (int) (long) (Long) v);
            case Opcodes.L2F -> unary(st, src, sz, v -> (float) (long) (Long) v);
            case Opcodes.L2D -> unary(st, src, sz, v -> (double) (long) (Long) v);
            case Opcodes.F2I -> unary(st, src, sz, v -> (int) (float) (Float) v);
            case Opcodes.F2L -> unary(st, src, sz, v -> (long) (float) (Float) v);
            case Opcodes.F2D -> unary(st, src, sz, v -> (double) (float) (Float) v);
            case Opcodes.D2I -> unary(st, src, sz, v -> (int) (double) (Double) v);
            case Opcodes.D2L -> unary(st, src, sz, v -> (long) (double) (Double) v);
            case Opcodes.D2F -> unary(st, src, sz, v -> (float) (double) (Double) v);
            case Opcodes.INEG -> unary(st, src, sz, v -> -(Integer) v);
            case Opcodes.LNEG -> unary(st, src, sz, v -> -(Long) v);
            case Opcodes.FNEG -> unary(st, src, sz, v -> -(Float) v);
            case Opcodes.DNEG -> unary(st, src, sz, v -> -(Double) v);
            case Opcodes.IADD, Opcodes.ISUB, Opcodes.IMUL, Opcodes.IDIV, Opcodes.IREM,
                 Opcodes.IAND, Opcodes.IOR, Opcodes.IXOR, Opcodes.ISHL, Opcodes.ISHR, Opcodes.IUSHR -> {
                Object bo = st.pop(); src.pop(); sz.pop();
                Object ao = st.pop(); int sa = src.pop(); sz.pop();
                if (bo == UNK || ao == UNK) { push(st, src, sz, UNK, sa, 1); return true; }
                int b = (Integer) bo, a = (Integer) ao;
                Integer r = switch (op) {
                    case Opcodes.IADD -> a + b;
                    case Opcodes.ISUB -> a - b;
                    case Opcodes.IMUL -> a * b;
                    case Opcodes.IDIV -> b != 0 ? a / b : null;
                    case Opcodes.IREM -> b != 0 ? a % b : null;
                    case Opcodes.IAND -> a & b;
                    case Opcodes.IOR -> a | b;
                    case Opcodes.IXOR -> a ^ b;
                    case Opcodes.ISHL -> a << (b & 31);
                    case Opcodes.ISHR -> a >> (b & 31);
                    default -> a >>> (b & 31);
                };
                push(st, src, sz, r == null ? UNK : r, sa, 1);
            }
            case Opcodes.LADD, Opcodes.LSUB, Opcodes.LMUL, Opcodes.LDIV, Opcodes.LREM,
                 Opcodes.LAND, Opcodes.LOR, Opcodes.LXOR -> {
                Object bo = st.pop(); src.pop(); sz.pop();
                Object ao = st.pop(); int sa = src.pop(); sz.pop();
                if (bo == UNK || ao == UNK) { push(st, src, sz, UNK, sa, 2); return true; }
                long b = (Long) bo, a = (Long) ao;
                Long r = switch (op) {
                    case Opcodes.LADD -> a + b;
                    case Opcodes.LSUB -> a - b;
                    case Opcodes.LMUL -> a * b;
                    case Opcodes.LDIV -> b != 0 ? a / b : null;
                    case Opcodes.LREM -> b != 0 ? a % b : null;
                    case Opcodes.LAND -> a & b;
                    case Opcodes.LOR -> a | b;
                    default -> a ^ b;
                };
                push(st, src, sz, r == null ? UNK : r, sa, 2);
            }
            case Opcodes.LSHL, Opcodes.LSHR, Opcodes.LUSHR -> {
                Object bo = st.pop(); src.pop(); sz.pop();
                Object ao = st.pop(); int sa = src.pop(); sz.pop();
                if (bo == UNK || ao == UNK) { push(st, src, sz, UNK, sa, 2); return true; }
                int b = (Integer) bo;
                long a = (Long) ao;
                long r = switch (op) {
                    case Opcodes.LSHL -> a << (b & 63);
                    case Opcodes.LSHR -> a >> (b & 63);
                    default -> a >>> (b & 63);
                };
                push(st, src, sz, r, sa, 2);
            }
            default -> {
                // Tolerate anything else: keep the stack model consistent so the
                // walk can continue, but mark the produced values unknown.
                int[] ss = Rewriter.stackSizes(x);
                if (ss == null) return false;
                for (int i = 0; i < ss[0]; i++) {
                    if (st.isEmpty()) return false;
                    st.pop();
                    src.pop();
                    sz.pop();
                }
                int[] produced = wordSizes(x);
                if (produced != null) {
                    for (int w : produced) push(st, src, sz, UNK, -1, w);
                } else {
                    push(st, src, sz, UNK, -1, ss[1]);
                }
            }
        }
        return true;
    }

    private static void dup1(Deque<Object> st, Deque<Integer> src, Deque<Integer> sz) {
        Object a = st.peek();
        int sa = src.peek();
        push(st, src, sz, a, sa, 1);
    }

    private static void dup2(Deque<Object> st, Deque<Integer> src, Deque<Integer> sz) {
        if (sz.peek() == 2) {
            Object a = st.peek();
            int sa = src.peek();
            push(st, src, sz, a, sa, 2);
            return;
        }
        Object a = st.pop(); int sa = src.pop(); sz.pop();
        Object b = st.peek(); int sb = src.peek();
        push(st, src, sz, a, sa, 1);
        push(st, src, sz, b, sb, 1);
        push(st, src, sz, a, sa, 1);
    }

    private static void dupX1(Deque<Object> st, Deque<Integer> src, Deque<Integer> sz) {
        Object a = st.pop(); int sa = src.pop(); sz.pop();
        Object b = st.pop(); int sb = src.pop(); sz.pop();
        push(st, src, sz, a, sa, 1);
        push(st, src, sz, b, sb, 1);
        push(st, src, sz, a, sa, 1);
    }

    private static void dupX2(Deque<Object> st, Deque<Integer> src, Deque<Integer> sz) {
        Object a = st.pop(); int sa = src.pop(); sz.pop();
        if (sz.peek() == 2) {
            Object b = st.pop(); int sb = src.pop(); sz.pop();
            push(st, src, sz, a, sa, 1);
            push(st, src, sz, b, sb, 2);
            push(st, src, sz, a, sa, 1);
            return;
        }
        Object b = st.pop(); int sb = src.pop(); sz.pop();
        Object c = st.pop(); int sc = src.pop(); sz.pop();
        push(st, src, sz, a, sa, 1);
        push(st, src, sz, c, sc, 1);
        push(st, src, sz, b, sb, 1);
        push(st, src, sz, a, sa, 1);
    }

    private static void dup2X1(Deque<Object> st, Deque<Integer> src, Deque<Integer> sz) {
        int top = sz.peek();
        if (top == 2) {
            Object a = st.pop(); int sa = src.pop(); sz.pop();
            Object b = st.pop(); int sb = src.pop(); sz.pop();
            push(st, src, sz, a, sa, 2);
            push(st, src, sz, b, sb, 1);
            push(st, src, sz, a, sa, 2);
            return;
        }
        Object a = st.pop(); int sa = src.pop(); sz.pop();
        Object b = st.pop(); int sb = src.pop(); sz.pop();
        Object c = st.pop(); int sc = src.pop(); sz.pop();
        push(st, src, sz, b, sb, 1);
        push(st, src, sz, a, sa, 1);
        push(st, src, sz, c, sc, 1);
        push(st, src, sz, b, sb, 1);
        push(st, src, sz, a, sa, 1);
    }

    private static void dup2X2(Deque<Object> st, Deque<Integer> src, Deque<Integer> sz) {
        int top = sz.peek();
        if (top == 2) {
            Object a = st.pop(); int sa = src.pop(); sz.pop();
            if (sz.peek() == 2) {
                Object b = st.pop(); int sb = src.pop(); sz.pop();
                push(st, src, sz, a, sa, 2);
                push(st, src, sz, b, sb, 2);
                push(st, src, sz, a, sa, 2);
            } else {
                Object b = st.pop(); int sb = src.pop(); sz.pop();
                Object c = st.pop(); int sc = src.pop(); sz.pop();
                push(st, src, sz, a, sa, 2);
                push(st, src, sz, c, sc, 1);
                push(st, src, sz, b, sb, 1);
                push(st, src, sz, a, sa, 2);
            }
            return;
        }
        Object a = st.pop(); int sa = src.pop(); sz.pop();
        Object b = st.pop(); int sb = src.pop(); sz.pop();
        if (sz.peek() == 2) {
            Object c = st.pop(); int sc = src.pop(); sz.pop();
            push(st, src, sz, b, sb, 1);
            push(st, src, sz, a, sa, 1);
            push(st, src, sz, c, sc, 2);
            push(st, src, sz, b, sb, 1);
            push(st, src, sz, a, sa, 1);
            return;
        }
        Object c = st.pop(); int sc = src.pop(); sz.pop();
        Object d = st.pop(); int sd = src.pop(); sz.pop();
        push(st, src, sz, b, sb, 1);
        push(st, src, sz, a, sa, 1);
        push(st, src, sz, d, sd, 1);
        push(st, src, sz, c, sc, 1);
        push(st, src, sz, b, sb, 1);
        push(st, src, sz, a, sa, 1);
    }

    /**
     * Word sizes of the values an instruction pushes, or {@code null} when the
     * shape is unknown. Needed because the DUP family works on slots, and a
     * category-2 value occupies two of them.
     */
    private static int[] wordSizes(AbstractInsnNode x) {
        int op = x.getOpcode();
        if (x instanceof MethodInsnNode mi) {
            Type rt = Type.getReturnType(mi.desc);
            return rt.getSort() == Type.VOID ? new int[0] : new int[]{rt.getSize()};
        }
        if (x instanceof InvokeDynamicInsnNode id) {
            Type rt = Type.getReturnType(id.desc);
            return rt.getSort() == Type.VOID ? new int[0] : new int[]{rt.getSize()};
        }
        if (x instanceof FieldInsnNode fi) {
            if (op == Opcodes.PUTSTATIC || op == Opcodes.PUTFIELD) return new int[0];
            return new int[]{Type.getType(fi.desc).getSize()};
        }
        if (x instanceof TypeInsnNode) {
            if (op == Opcodes.NEW || op == Opcodes.ANEWARRAY) return new int[]{1};
            if (op == Opcodes.CHECKCAST || op == Opcodes.INSTANCEOF) return new int[]{1};
        }
        if (x instanceof MultiANewArrayInsnNode) return new int[]{1};
        if (x instanceof IntInsnNode) {
            if (op == Opcodes.NEWARRAY) return new int[]{1};
            return null;
        }
        return switch (op) {
            case Opcodes.IALOAD, Opcodes.FALOAD, Opcodes.AALOAD, Opcodes.BALOAD,
                 Opcodes.CALOAD, Opcodes.SALOAD -> new int[]{1};
            case Opcodes.LALOAD, Opcodes.DALOAD -> new int[]{2};
            case Opcodes.IASTORE, Opcodes.FASTORE, Opcodes.AASTORE, Opcodes.BASTORE,
                 Opcodes.CASTORE, Opcodes.SASTORE, Opcodes.LASTORE, Opcodes.DASTORE -> new int[0];
            case Opcodes.ARRAYLENGTH -> new int[]{1};
            case Opcodes.LCMP, Opcodes.FCMPL, Opcodes.FCMPG, Opcodes.DCMPL, Opcodes.DCMPG -> new int[]{1};
            default -> null;
        };
    }

    private static void push(Deque<Object> st, Deque<Integer> src, Deque<Integer> sz,
                             Object v, int s) {
        push(st, src, sz, v, s, (v instanceof Long || v instanceof Double) ? 2 : 1);
    }

    private static void push(Deque<Object> st, Deque<Integer> src, Deque<Integer> sz,
                             Object v, int s, int words) {
        st.push(v);
        src.push(s);
        sz.push(words);
    }

    private interface UnOp {
        Object apply(Object v);
    }

    /** Pops one value and pushes its folded image, preserving the source slot. */
    private static void unary(Deque<Object> st, Deque<Integer> src, Deque<Integer> sz, UnOp f) {
        Object v = st.pop();
        int s = src.pop();
        sz.pop();
        push(st, src, sz, v == UNK ? UNK : f.apply(v), s);
    }

    /**
     * Bounds of the instructions that push argument {@code index} of
     * {@code invoke}, as {@code {first, last}} — or {@code null} when the
     * argument window is not straight-line.
     */
    public static AbstractInsnNode[] argBounds(MethodNode m, MethodInsnNode invoke, int index) {
        Type[] ts = Type.getArgumentTypes(invoke.desc);
        if (index < 0 || index >= ts.length) return null;
        List<AbstractInsnNode> ins = ClassIO.list(m);
        int idx = ins.indexOf(invoke);
        if (idx < 0) return null;

        int argWords = 0;
        for (Type t : ts) argWords += t.getSize();
        List<AbstractInsnNode> window = new ArrayList<>();
        int need = argWords;
        for (int k = idx - 1; k >= 0; k--) {
            AbstractInsnNode x = ins.get(k);
            if (isPseudo(x)) continue;
            if (window.size() >= MAX_WINDOW) return null;
            int[] ss = Rewriter.stackSizes(x);
            if (ss == null) return null;
            window.add(0, x);
            need = need - ss[1] + ss[0];
            if (need <= 0) break;
        }
        if (need != 0 || window.isEmpty() || !selfContained(window)) return null;

        int[] words = new int[ts.length];
        int total = 0;
        for (int i = 0; i < ts.length; i++) {
            words[i] = ts[i].getSize();
            total += words[i];
        }
        int[][] spans = argSpans(window, words);
        if (spans[index][0] > spans[index][1] || spans[index][1] > window.size()) return null;
        return new AbstractInsnNode[]{window.get(spans[index][0]), window.get(spans[index][1] - 1)};
    }

    /** Number of words an argument descriptor occupies. */
    public static int words(String desc) {
        return switch (desc.charAt(0)) {
            case 'J', 'D' -> 2;
            default -> 1;
        };
    }

    /**
     * Evaluates the single value produced by the expression that ends at
     * {@code last} (the last instruction pushing it).
     *
     * @return the value, {@link #UNK}, or {@code null} when the expression is
     *         not straight-line
     */
    public static Object evalValue(MethodNode m, AbstractInsnNode last, int words,
                                   Map<Integer, Object> seedLocals) {
        if (words <= 0) return null;
        List<AbstractInsnNode> ins = ClassIO.list(m);
        int idx = ins.indexOf(last);
        if (idx < 0) return null;

        List<AbstractInsnNode> window = new ArrayList<>();
        int need = words;
        for (int k = idx; k >= 0; k--) {
            AbstractInsnNode x = ins.get(k);
            if (isPseudo(x)) continue;
            if (window.size() >= MAX_WINDOW) return null;
            int[] ss = Rewriter.stackSizes(x);
            if (ss == null) return null;
            window.add(0, x);
            need = need - ss[1] + ss[0];
            if (need <= 0) break;
        }
        if (need != 0 || window.isEmpty()) return null;
        if (!selfContained(window)) return null;

        Set<LabelNode> bounds = new HashSet<>(ClassIO.jumpTargets(m));
        if (m.tryCatchBlocks != null) for (TryCatchBlockNode t : m.tryCatchBlocks) {
            bounds.add(t.start);
            bounds.add(t.end);
            bounds.add(t.handler);
        }
        for (AbstractInsnNode x = window.get(0); x != null && x != last; x = x.getNext()) {
            if (x instanceof LabelNode l && bounds.contains(l)) return null;
        }

        Map<Integer, Object> locals = prefixLocals(m, ins, seedLocals);
        Deque<Object> st = new ArrayDeque<>();
        Deque<Integer> src = new ArrayDeque<>();
        Deque<Integer> sz = new ArrayDeque<>();
        for (AbstractInsnNode x : window) {
            if (!step(x, st, src, sz, locals, seedLocals, null)) return null;
        }
        return st.isEmpty() ? null : st.peek();
    }
}
