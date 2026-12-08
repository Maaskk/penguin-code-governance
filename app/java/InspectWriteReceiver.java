import com.sun.source.tree.*;
import com.sun.source.util.*;
import java.nio.file.Path;
import java.util.*;
import javax.tools.*;

// Local syntax only. No type attribution, actual I/O, or target execution.
public class InspectWriteReceiver {
    static final String UNKNOWN = "unknown\t0\t0\t0\t0";
    static final Map<String,String> TYPES = Map.of(
        "java.io.FileWriter", "file_writer_constructor",
        "java.io.FileOutputStream", "file_output_stream_constructor",
        "java.io.StringWriter", "string_writer_constructor",
        "java.io.ByteArrayOutputStream", "byte_array_output_stream_constructor");

    static String resolve(CompilationUnitTree unit, Tree type) {
        String name = type.toString();
        if (TYPES.containsKey(name)) return name;
        for (ImportTree imp : unit.getImports()) {
            String qualified = imp.getQualifiedIdentifier().toString();
            if (!imp.isStatic() && TYPES.containsKey(qualified)
                    && qualified.endsWith("." + name)) return qualified;
        }
        return "";
    }

    static String inspect(CompilationUnitTree unit, SourcePositions positions, long sink) {
        String[] observed = ObserveDigestUse.observe(unit, positions, sink).split("\\t");
        if (observed.length != 5 || !observed[0].equals("write_named_call_argument")) return UNKNOWN;
        long useStart = Long.parseLong(observed[3]), useEnd = Long.parseLong(observed[4]);
        List<TreePath> uses = new ArrayList<>();
        new TreePathScanner<Void,Void>() {
            @Override public Void visitExpressionStatement(ExpressionStatementTree node, Void unused) {
                if (ObserveDigestUse.line(unit, positions, node, false) == useStart
                        && ObserveDigestUse.line(unit, positions, node, true) == useEnd
                        && node.getExpression() instanceof MethodInvocationTree m
                        && ObserveDigestUse.methodName(m).equals("write"))
                    uses.add(getCurrentPath());
                return super.visitExpressionStatement(node, unused);
            }
        }.scan(unit, null);
        if (uses.size() != 1) return UNKNOWN;
        TreePath use = uses.get(0);
        if (!(use.getParentPath().getLeaf() instanceof BlockTree block)) return UNKNOWN;
        ExpressionStatementTree statement = (ExpressionStatementTree) use.getLeaf();
        MethodInvocationTree call = (MethodInvocationTree) statement.getExpression();
        if (!(call.getMethodSelect() instanceof MemberSelectTree select)
                || !(select.getExpression() instanceof IdentifierTree id)) return UNKNOWN;
        String receiver = id.getName().toString();
        List<? extends StatementTree> statements = block.getStatements();
        int at = statements.indexOf(statement);
        if (at < 0) return UNKNOWN;
        for (int i = at - 1; i >= 0; i--) {
            StatementTree prior = statements.get(i);
            if (!ObserveDigestUse.mentions(prior, receiver)) continue;
            if (!(prior instanceof VariableTree declaration)
                    || !declaration.getName().contentEquals(receiver)
                    || !(declaration.getInitializer() instanceof NewClassTree ctor)
                    || ctor.getClassBody() != null || ctor.getEnclosingExpression() != null
                    || ctor.getArguments().stream().anyMatch(a -> ObserveDigestUse.mentions(a, receiver)))
                return UNKNOWN;
            String declared = resolve(unit, declaration.getType());
            String constructed = resolve(unit, ctor.getIdentifier());
            if (declared.isEmpty() || !declared.equals(constructed)) return UNKNOWN;
            return TYPES.get(constructed) + "\t"
                + ObserveDigestUse.line(unit,positions,declaration,false) + "\t"
                + ObserveDigestUse.line(unit,positions,declaration,true) + "\t"
                + useStart + "\t" + useEnd;
        }
        return UNKNOWN;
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
            System.out.println(inspect(units.get(0), Trees.instance(task).getSourcePositions(),
                                       Long.parseLong(args[1])));
        }
    }
}
