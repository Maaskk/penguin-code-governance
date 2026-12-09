import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.util.*;

/** Parse target text only, never compile or execute target classes. */
public final class ProductSyntax {
    record Hit(String kind, Tree tree) {}
    static String literal(ExpressionTree t) {
        return t instanceof LiteralTree l && l.getValue() instanceof String s ? s : "";
    }
    static boolean weak(String s) {
        return Set.of("MD5","SHA1","SHA-1").contains(s.toUpperCase(Locale.ROOT));
    }
    static final Set<String> SQL=Set.of("execute","executeQuery","executeUpdate","executeLargeUpdate",
        "addBatch","prepareStatement","prepareCall","batchUpdate","query","queryForObject",
        "queryForMap","queryForRowSet","queryForList","update");
    public static void main(String[] args) throws Exception {
        int line=Integer.parseInt(args[1]); String route=args[2];
        var compiler=ToolProvider.getSystemJavaCompiler();
        var diagnostics=new DiagnosticCollector<JavaFileObject>();
        try(var fm=compiler.getStandardFileManager(diagnostics,null,java.nio.charset.StandardCharsets.UTF_8)) {
            var task=(JavacTask)compiler.getTask(null,fm,diagnostics,List.of("-proc:none"),null,
                fm.getJavaFileObjectsFromStrings(List.of(args[0])));
            var units=new ArrayList<CompilationUnitTree>();
            for(var u:task.parse()) units.add(u);
            if(units.size()!=1 || diagnostics.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR)) return;
            var unit=units.get(0); var pos=Trees.instance(task).getSourcePositions();
            var calls=new ArrayList<Hit>(); var literals=new ArrayList<Hit>();
            new TreeScanner<Void,Void>() {
                boolean located(Tree t) {
                    long start=pos.getStartPosition(unit,t);
                    return start>=0 && unit.getLineMap().getLineNumber(start)==line;
                }
                @Override public Void visitLiteral(LiteralTree t,Void v) {
                    if(route.equals("digest") && located(t) && t.getValue() instanceof String s && weak(s))
                        literals.add(new Hit("weak_digest_literal_only",t));
                    return super.visitLiteral(t,v);
                }
                @Override public Void visitMethodInvocation(MethodInvocationTree t,Void v) {
                    if(located(t) && !t.getArguments().isEmpty() && t.getMethodSelect() instanceof MemberSelectTree s) {
                        String method=s.getIdentifier().toString(); String receiver=s.getExpression().toString();
                        ExpressionTree a=t.getArguments().get(0);
                        if(route.equals("digest") && method.equals("getInstance") &&
                           Set.of("MessageDigest","java.security.MessageDigest").contains(receiver) && weak(literal(a)))
                            calls.add(new Hit("weak_digest_named_call",t));
                        if(route.equals("cipher") && method.equals("getInstance") &&
                           Set.of("Cipher","javax.crypto.Cipher").contains(receiver) && literal(a).equalsIgnoreCase("DES"))
                            calls.add(new Hit("legacy_cipher_named_call",t));
                        if(route.equals("sql") && SQL.contains(method)) {
                            while(a instanceof ParenthesizedTree p) a=p.getExpression();
                            calls.add(new Hit(a.getKind()==Tree.Kind.PLUS ? "sql_plus_expression" : "sql_named_call_other_argument",t));
                        }
                    }
                    return super.visitMethodInvocation(t,v);
                }
            }.scan(unit,null);
            var hits=calls.isEmpty()?literals:calls;
            if(hits.size()!=1) return;
            var hit=hits.get(0);
            long start=pos.getStartPosition(unit,hit.tree()),end=pos.getEndPosition(unit,hit.tree());
            if(start<0 || end<=start) return;
            System.out.printf("%s\t%d\t%d%n",hit.kind(),unit.getLineMap().getLineNumber(start),unit.getLineMap().getLineNumber(end-1));
        }
    }
}
