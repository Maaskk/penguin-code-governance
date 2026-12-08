import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.nio.file.Path;
import java.util.*;
import javax.tools.*;

// Parse-only, local syntactic observation. No target compilation, execution,
// type attribution, interprocedural flow or security-purpose verdict.
public class ObserveDigestUse {
    static final String UNKNOWN = "unknown\t0\t0\t0\t0";
    static boolean id(Tree tree, String name) {
        return tree instanceof IdentifierTree i && i.getName().contentEquals(name);
    }
    static boolean mentions(Tree tree, String name) {
        final boolean[] found = {false};
        new TreeScanner<Void, Void>() {
            @Override public Void visitIdentifier(IdentifierTree node, Void unused) {
                if (node.getName().contentEquals(name)) found[0] = true;
                return super.visitIdentifier(node, unused);
            }
            @Override public Void visitVariable(VariableTree node, Void unused) {
                if (node.getName().contentEquals(name)) found[0] = true;
                return super.visitVariable(node, unused);
            }
        }.scan(tree, null);
        return found[0];
    }
    static boolean receiver(MethodInvocationTree call, String variable, String method) {
        return call.getMethodSelect() instanceof MemberSelectTree m
            && id(m.getExpression(), variable) && m.getIdentifier().contentEquals(method);
    }
    // Deliberately narrow expression grammar: no lambdas, nested declarations,
    // assignments, receivers, conditional expressions, aliases or array flow.
    static boolean argumentContains(ExpressionTree tree, String name) {
        if (id(tree, name)) return true;
        if (tree instanceof ParenthesizedTree p) return argumentContains(p.getExpression(), name);
        if (tree instanceof TypeCastTree c) return argumentContains(c.getExpression(), name);
        if (tree instanceof BinaryTree b && b.getKind() == Tree.Kind.PLUS)
            return argumentContains(b.getLeftOperand(), name) || argumentContains(b.getRightOperand(), name);
        if (tree instanceof MethodInvocationTree m)
            return m.getArguments().stream().anyMatch(a -> argumentContains(a, name));
        return false;
    }
    static String methodName(MethodInvocationTree m) {
        Tree select = m.getMethodSelect();
        if (select instanceof MemberSelectTree s) return s.getIdentifier().toString();
        if (select instanceof IdentifierTree i) return i.getName().toString();
        return "";
    }
    static long line(CompilationUnitTree unit, SourcePositions positions, Tree node, boolean end) {
        long pos = end ? positions.getEndPosition(unit, node) - 1
                       : positions.getStartPosition(unit, node);
        return pos < 0 ? 0 : unit.getLineMap().getLineNumber(pos);
    }
    static String output(String kind, CompilationUnitTree u, SourcePositions p,
                         Tree digest, Tree use) {
        return kind + "\t" + line(u,p,digest,false) + "\t" + line(u,p,digest,true)
            + "\t" + (use == null ? 0 : line(u,p,use,false))
            + "\t" + (use == null ? 0 : line(u,p,use,true));
    }
    static String observe(CompilationUnitTree unit, SourcePositions pos, long sink) {
        List<TreePath> matches = new ArrayList<>();
        new TreePathScanner<Void, Void>() {
            @Override public Void visitMethodInvocation(MethodInvocationTree node, Void unused) {
                if (node.getMethodSelect() instanceof MemberSelectTree m
                    && m.getIdentifier().contentEquals("getInstance")
                    && Set.of("MessageDigest", "java.security.MessageDigest").contains(m.getExpression().toString())
                    && line(unit, pos, node, false) == sink)
                    matches.add(getCurrentPath());
                return super.visitMethodInvocation(node, unused);
            }
        }.scan(unit, null);
        if (matches.size() != 1) return UNKNOWN;
        TreePath callPath = matches.get(0);
        TreePath declPath = callPath.getParentPath();
        if (declPath == null || !(declPath.getLeaf() instanceof VariableTree decl)
            || decl.getInitializer() != callPath.getLeaf()
            || !Set.of("MessageDigest", "java.security.MessageDigest").contains(decl.getType().toString())
            || declPath.getParentPath() == null
            || !(declPath.getParentPath().getLeaf() instanceof BlockTree block)) return UNKNOWN;
        List<? extends StatementTree> statements = block.getStatements();
        int start = statements.indexOf(decl);
        if (start < 0) return UNKNOWN;
        String receiver = decl.getName().toString();
        VariableTree digest = null;
        int at = -1;
        for (int i = start + 1; i < statements.size(); i++) {
            StatementTree statement = statements.get(i);
            if (!mentions(statement, receiver)) continue;
            if (statement instanceof ExpressionStatementTree e
                && e.getExpression() instanceof MethodInvocationTree m
                && receiver(m, receiver, "update")
                && m.getArguments().stream().noneMatch(a -> mentions(a, receiver))) continue;
            if (statement instanceof VariableTree v && v.getType().toString().equals("byte[]")
                && v.getInitializer() instanceof MethodInvocationTree m
                && receiver(m, receiver, "digest")
                && m.getArguments().stream().noneMatch(a -> mentions(a, receiver))) {
                digest = v;
                at = i;
            }
            break;
        }
        if (digest == null) return UNKNOWN;
        String value = digest.getName().toString();
        for (int i = at + 1; i < statements.size(); i++) {
            StatementTree statement = statements.get(i);
            if (!mentions(statement, value)) continue;
            if (statement instanceof ReturnTree r && id(r.getExpression(), value))
                return output("direct_return", unit, pos, digest, statement);
            if (statement instanceof ExpressionStatementTree e
                && e.getExpression() instanceof MethodInvocationTree m
                && m.getArguments().stream().anyMatch(a -> argumentContains(a, value))) {
                String name = methodName(m);
                String kind = name.equals("write") ? "write_named_call_argument"
                    : Set.of("print","println").contains(name) ? "print_named_call_argument"
                    : "other_call_argument";
                return output(kind, unit, pos, digest, statement);
            }
            // First lexical reference is unsupported: do not follow later uses.
            break;
        }
        return output("digest_call_observed_use_unresolved", unit, pos, digest, null);
    }
    public static void main(String[] args) throws Exception {
        if (args.length != 2) { System.out.println(UNKNOWN); return; }
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) { System.out.println(UNKNOWN); return; }
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        try (StandardJavaFileManager fm = compiler.getStandardFileManager(diagnostics, null,
                java.nio.charset.StandardCharsets.UTF_8)) {
            JavacTask task = (JavacTask) compiler.getTask(null, fm, diagnostics,
                List.of("-proc:none"), null, fm.getJavaFileObjects(Path.of(args[0])));
            List<CompilationUnitTree> units = new ArrayList<>();
            task.parse().forEach(units::add);
            if (units.size() != 1 || diagnostics.getDiagnostics().stream()
                    .anyMatch(d -> d.getKind() == Diagnostic.Kind.ERROR)) {
                System.out.println(UNKNOWN); return;
            }
            System.out.println(observe(units.get(0), Trees.instance(task).getSourcePositions(),
                                       Long.parseLong(args[1])));
        }
    }
}
