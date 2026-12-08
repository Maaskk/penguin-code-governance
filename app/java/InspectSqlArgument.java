import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.util.*;

/** Parse-only observation of the first argument of one exact SQL-named call. */
public final class InspectSqlArgument {
    static String shape(ExpressionTree t) {
        while (t instanceof ParenthesizedTree p) t=p.getExpression();
        if (t instanceof LiteralTree l)
            return l.getValue() instanceof String s ?
                (s.contains("?") ? "string_literal_question_mark" : "string_literal") : "other_literal";
        if (t instanceof BinaryTree b && b.getKind()==Tree.Kind.PLUS) return "plus_expression";
        if (t instanceof IdentifierTree) return "identifier";
        if (t instanceof MemberSelectTree) return "member_select";
        if (t instanceof MethodInvocationTree) return "method_invocation";
        return "other_expression";
    }

    public static void main(String[] args) throws Exception {
        if (args.length!=3) throw new IllegalArgumentException("Expected file, line and method");
        int line=Integer.parseInt(args[1]);
        String method=args[2];
        var compiler=ToolProvider.getSystemJavaCompiler();
        var diagnostics=new DiagnosticCollector<JavaFileObject>();
        try(var fm=compiler.getStandardFileManager(diagnostics,null,java.nio.charset.StandardCharsets.UTF_8)) {
            JavacTask task=(JavacTask)compiler.getTask(null,fm,diagnostics,List.of("-proc:none"),null,
                fm.getJavaFileObjectsFromStrings(List.of(args[0])));
            var units=new ArrayList<CompilationUnitTree>();
            for(var u:task.parse()) units.add(u);
            if(units.size()!=1 || diagnostics.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR))
                throw new IllegalArgumentException("Parse error");
            var unit=units.get(0);
            var positions=Trees.instance(task).getSourcePositions();
            var hits=new ArrayList<MethodInvocationTree>();
            new TreeScanner<Void,Void>() {
                @Override public Void visitMethodInvocation(MethodInvocationTree t, Void v) {
                    long start=positions.getStartPosition(unit,t);
                    if(start>=0 && unit.getLineMap().getLineNumber(start)==line &&
                       t.getMethodSelect() instanceof MemberSelectTree s &&
                       s.getIdentifier().contentEquals(method)) hits.add(t);
                    return super.visitMethodInvocation(t,v);
                }
            }.scan(unit,null);
            if(hits.size()!=1 || hits.get(0).getArguments().isEmpty()) return;
            var argument=hits.get(0).getArguments().get(0);
            long start=positions.getStartPosition(unit,argument), end=positions.getEndPosition(unit,argument);
            if(start<0 || end<=start) return;
            System.out.printf("%s\t%d\t%d%n",shape(argument),
                unit.getLineMap().getLineNumber(start),unit.getLineMap().getLineNumber(end-1));
        }
    }
}
