import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.nio.file.*;
import java.util.*;

/** Parse-only SQL call inventory and narrow local constant witnesses. */
public final class SqlEvidence {
    static final Set<String> JDBC = Set.of("execute", "executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch", "prepareStatement", "prepareCall");
    static final Set<String> SPRING = Set.of("batchUpdate", "query", "queryForObject", "queryForMap", "queryForRowSet", "queryForList", "update");
    static Object value(ExpressionTree t, Map<String,Object> env) {
        if (t instanceof ParenthesizedTree p) return value(p.getExpression(), env);
        if (t instanceof LiteralTree l) return l.getValue();
        if (t instanceof IdentifierTree i) return env.get(i.getName().toString());
        if (t instanceof MethodInvocationTree m && m.getMethodSelect() instanceof MemberSelectTree s &&
            s.getIdentifier().contentEquals("charAt") && m.getArguments().size()==1 &&
            value(s.getExpression(),env) instanceof String text && value(m.getArguments().get(0),env) instanceof Integer i && i>=0 && i<text.length()) return text.charAt(i);
        if (t instanceof BinaryTree b && value(b.getLeftOperand(),env) instanceof Integer x && value(b.getRightOperand(),env) instanceof Integer y) {
            return switch (b.getKind()) {
                case PLUS -> x+y; case MINUS -> x-y; case MULTIPLY -> x*y;
                case DIVIDE -> y==0 ? null : x/y; case REMAINDER -> y==0 ? null : x%y;
                case GREATER_THAN -> x>y; case GREATER_THAN_EQUAL -> x>=y;
                case LESS_THAN -> x<y; case LESS_THAN_EQUAL -> x<=y;
                case EQUAL_TO -> x.equals(y); case NOT_EQUAL_TO -> !x.equals(y);
                default -> null;
            };
        }
        return null;
    }
    static class Inspector extends TreeScanner<Void,Void> {
        final CompilationUnitTree unit; final SourcePositions positions; final String name;
        Inspector(CompilationUnitTree unit, Trees trees) {
            this.unit=unit; positions=trees.getSourcePositions(); name=Path.of(unit.getSourceFile().toUri()).getFileName().toString();
        }
        void emit(Tree t, String kind, String detail) {
            long pos=positions.getStartPosition(unit,t);
            if(pos<0) throw new IllegalStateException("Missing position");
            System.out.printf("%s\t%d\t%s\t%s%n",name,unit.getLineMap().getLineNumber(pos),kind,detail);
        }
        @Override public Void visitMethodInvocation(MethodInvocationTree t, Void v) {
            if (t.getMethodSelect() instanceof MemberSelectTree s && !t.getArguments().isEmpty()) {
                String method=s.getIdentifier().toString();
                if (JDBC.contains(method)) emit(t,"jdbc_call",method);
                else if (SPRING.contains(method)) emit(t,"framework_call",method);
            }
            return super.visitMethodInvocation(t,v);
        }
        @Override public Void visitBlock(BlockTree block, Void v) {
            Map<String,Object> env=new HashMap<>();
            for (StatementTree st:block.getStatements()) {
                if(st instanceof VariableTree var) {
                    Object val=value(var.getInitializer(),env);
                    String type=var.getType().toString();
                    if ((type.equals("int") && val instanceof Integer) || (type.equals("char") && val instanceof Character) ||
                        (type.equals("boolean") && val instanceof Boolean) || (type.equals("String") && val instanceof String)) {
                        env.put(var.getName().toString(),val); continue;
                    }
                    // Unknown initializer may contain side effects on other locals.
                    env.clear(); continue;
                }
                ExpressionTree condition=null;
                if(st instanceof IfTree i) condition=i.getCondition();
                else if(st instanceof ExpressionStatementTree e && e.getExpression() instanceof AssignmentTree a && a.getExpression() instanceof ConditionalExpressionTree c) condition=c.getCondition();
                if(condition!=null && value(condition,env) instanceof Boolean b) emit(condition,"constant_condition",b.toString());
                if(st instanceof SwitchTree sw && value(sw.getExpression(),env) instanceof Character ch) emit(sw.getExpression(),"constant_char_selector",Integer.toString(ch));
                env.clear();
            }
            return super.visitBlock(block,v);
        }
    }
    public static void main(String[] args) throws Exception {
        JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();
        DiagnosticCollector<JavaFileObject> diagnostics=new DiagnosticCollector<>();
        try(var fm=compiler.getStandardFileManager(diagnostics,null,java.nio.charset.StandardCharsets.UTF_8)) {
            JavacTask task=(JavacTask)compiler.getTask(null,fm,diagnostics,List.of("-proc:none"),null,fm.getJavaFileObjectsFromStrings(Arrays.asList(args)));
            var units=new ArrayList<CompilationUnitTree>(); for(var u:task.parse()) units.add(u);
            if(diagnostics.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR)) throw new IllegalArgumentException("Parse error");
            if(units.size()!=args.length) throw new IllegalArgumentException("Incomplete parse");
            Trees trees=Trees.instance(task); for(var u:units) new Inspector(u,trees).scan(u,null);
        }
    }
}
