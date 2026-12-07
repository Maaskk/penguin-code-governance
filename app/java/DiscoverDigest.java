import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.nio.file.*;
import java.util.*;

/** Parse-only literal digest discovery. No target execution or label access. */
public class DiscoverDigest {
    static final Set<String> WEAK = Set.of("MD2", "MD5", "SHA", "SHA1");
    static final Set<String> NAMES = Set.of("java", "MessageDigest");
    public static void main(String[] args) throws Exception {
        var compiler = ToolProvider.getSystemJavaCompiler();
        var diagnostics = new DiagnosticCollector<JavaFileObject>();
        try (var fm = compiler.getStandardFileManager(diagnostics, null, java.nio.charset.StandardCharsets.UTF_8)) {
            var task = (JavacTask) compiler.getTask(null, fm, diagnostics, List.of("-proc:none"), null,
                fm.getJavaFileObjectsFromPaths(Arrays.stream(args).map(Path::of).toList()));
            var units = new ArrayList<CompilationUnitTree>();
            for (var unit : task.parse()) units.add(unit);
            if (diagnostics.getDiagnostics().stream().anyMatch(d -> d.getKind() == Diagnostic.Kind.ERROR))
                throw new IllegalArgumentException("Parse error in source cohort");
            var positions = Trees.instance(task).getSourcePositions();
            for (var unit : units) {
                boolean imported = unit.getImports().stream().anyMatch(i -> !i.isStatic() &&
                    i.getQualifiedIdentifier().toString().equals("java.security.MessageDigest"));
                String file = Path.of(unit.getSourceFile().toUri()).getFileName().toString();
                var rows = new ArrayList<String>();
                boolean[] shadow = {false};
                new TreeScanner<Void,Void>() {
                    @Override public Void visitClass(ClassTree t, Void p) {
                        shadow[0] |= NAMES.contains(t.getSimpleName().toString());
                        return super.visitClass(t,p);
                    }
                    @Override public Void visitVariable(VariableTree t, Void p) {
                        shadow[0] |= NAMES.contains(t.getName().toString());
                        return super.visitVariable(t,p);
                    }
                    @Override public Void visitTypeParameter(TypeParameterTree t, Void p) {
                        shadow[0] |= NAMES.contains(t.getName().toString());
                        return super.visitTypeParameter(t,p);
                    }
                    @Override public Void visitMethodInvocation(MethodInvocationTree t, Void p) {
                        if (t.getMethodSelect() instanceof MemberSelectTree m && m.getIdentifier().contentEquals("getInstance")) {
                            String receiver = m.getExpression().toString();
                            if (receiver.equals("java.security.MessageDigest") || receiver.equals("MessageDigest")) {
                                long line = unit.getLineMap().getLineNumber(positions.getStartPosition(unit,t));
                                String status = "unresolved";
                                if ((receiver.startsWith("java.") || imported) && !t.getArguments().isEmpty() &&
                                    t.getArguments().get(0) instanceof LiteralTree l && l.getValue() instanceof String s)
                                    status = WEAK.contains(s.toUpperCase(Locale.ROOT).replace("-", "")) ? "weak_literal" : "outside_weak_list";
                                rows.add(line + "\t" + status);
                            }
                        }
                        return super.visitMethodInvocation(t,p);
                    }
                }.scan(unit,null);
                for (String row : rows) System.out.println(file + "\t" + (shadow[0] ? row.split("\t")[0] + "\tunresolved" : row));
            }
        }
    }
}
