import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.nio.file.*;
import java.util.*;

/** Straight-line collection origin candidates, not a taint or safety verdict. */
public final class CollectionEvidence {
    record Origin(String kind, long line) {}
    static final class State {
        final boolean list;
        final long created;
        final List<Origin> items = new ArrayList<>();
        final Map<String,Origin> entries = new HashMap<>();
        State(boolean list, long created) { this.list=list; this.created=created; }
    }
    static ExpressionTree unwrap(ExpressionTree e) {
        while (e instanceof ParenthesizedTree p) e=p.getExpression();
        return e;
    }
    static Object literal(ExpressionTree e) {
        return unwrap(e) instanceof LiteralTree l ? l.getValue() : null;
    }
    static String base(Tree t) {
        return t instanceof ParameterizedTypeTree p ? p.getType().toString() : t.toString();
    }
    static class Inspector extends TreeScanner<Void,Void> {
        final CompilationUnitTree unit; final SourcePositions pos; final String file;
        Inspector(CompilationUnitTree u, Trees trees) {
            unit=u; pos=trees.getSourcePositions(); file=Path.of(u.getSourceFile().toUri()).getFileName().toString();
        }
        long line(Tree t) { return unit.getLineMap().getLineNumber(pos.getStartPosition(unit,t)); }
        void emit(Tree t, State s, Origin o) {
            System.out.printf("%s\t%d\t%d\t%d\t%s%n",file,line(t),s.created,o==null?0:o.line(),o==null?"unresolved":o.kind());
        }
        Origin origin(ExpressionTree e, Map<String,State> active, long n) {
            e=unwrap(e);
            if(e instanceof LiteralTree l && l.getValue() instanceof String) return new Origin("literal_origin",n);
            if(e instanceof IdentifierTree i && !active.containsKey(i.getName().toString())) return new Origin("identifier_origin",n);
            return null;
        }
        boolean mutate(State s,String method,List<? extends ExpressionTree> args,Map<String,State> active,long n) {
            if(s.list && method.equals("add") && args.size()==1) {
                Origin o=origin(args.get(0),active,n); if(o==null || s.items.size()>=128) return false;
                s.items.add(o); return true;
            }
            if(s.list && method.equals("remove") && args.size()==1 && literal(args.get(0)) instanceof Integer i && i>=0 && i<s.items.size()) {
                s.items.remove((int)i); return true;
            }
            if(!s.list && method.equals("put") && args.size()==2 && literal(args.get(0)) instanceof String key) {
                Origin o=origin(args.get(1),active,n); if(o==null || s.entries.size()>=128) return false;
                s.entries.put(key,o); return true;
            }
            return false;
        }
        @Override public Void visitBlock(BlockTree block,Void unused) {
            Map<String,State> active=new HashMap<>(), known=new HashMap<>();
            for(StatementTree st:block.getStatements()) {
                VariableTree var=st instanceof VariableTree v?v:null;
                ExpressionTree e=var!=null?var.getInitializer():st instanceof ExpressionStatementTree x?x.getExpression():null;
                String assigned=var!=null?var.getName().toString():null;
                if(e instanceof AssignmentTree a && a.getVariable() instanceof IdentifierTree id) { assigned=id.getName().toString(); e=a.getExpression(); }
                if(var!=null && e instanceof NewClassTree n && n.getClassBody()==null && n.getEnclosingExpression()==null && n.getArguments().isEmpty()) {
                    String t=base(var.getType()), c=base(n.getIdentifier());
                    boolean list=c.equals("java.util.ArrayList") && Set.of("java.util.List","java.util.ArrayList").contains(t);
                    boolean map=c.equals("java.util.HashMap") && Set.of("java.util.Map","java.util.HashMap").contains(t);
                    if(list || map) { active.clear(); State s=new State(list,line(st)); active.put(assigned,s); known.put(assigned,s); continue; }
                }
                e=unwrap(e);
                if(e instanceof TypeCastTree cast && Set.of("String","java.lang.String").contains(cast.getType().toString())) e=unwrap(cast.getExpression());
                if(e instanceof MethodInvocationTree call && call.getMethodSelect() instanceof MemberSelectTree m && m.getExpression() instanceof IdentifierTree id) {
                    String receiver=id.getName().toString(), method=m.getIdentifier().toString(); State s=active.get(receiver);
                    var args=call.getArguments();
                    if(method.equals("get") && args.size()==1 && known.containsKey(receiver)) {
                        Origin o=null;
                        if(s!=null && s.list && literal(args.get(0)) instanceof Integer i && i>=0 && i<s.items.size()) o=s.items.get(i);
                        if(s!=null && !s.list && literal(args.get(0)) instanceof String key) o=s.entries.get(key);
                        emit(call,known.get(receiver),o);
                        if(s!=null && o!=null && assigned!=null && !active.containsKey(assigned)) continue;
                    } else if(s!=null && assigned==null && mutate(s,method,args,active,line(st))) continue;
                }
                // Unknown statement, alias, escape, reassignment or control flow invalidates state.
                active.clear();
                if(assigned!=null) known.remove(assigned);
            }
            return super.visitBlock(block,unused);
        }
    }
    public static void main(String[] args) throws Exception {
        var compiler=ToolProvider.getSystemJavaCompiler(); var diagnostics=new DiagnosticCollector<JavaFileObject>();
        try(var fm=compiler.getStandardFileManager(diagnostics,null,java.nio.charset.StandardCharsets.UTF_8)) {
            JavacTask task=(JavacTask)compiler.getTask(null,fm,diagnostics,List.of("-proc:none"),null,fm.getJavaFileObjectsFromStrings(Arrays.asList(args)));
            var units=new ArrayList<CompilationUnitTree>(); for(var u:task.parse()) units.add(u);
            if(units.size()!=args.length || diagnostics.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR)) throw new IllegalArgumentException("Incomplete parse");
            Trees trees=Trees.instance(task); for(var u:units) new Inspector(u,trees).scan(u,null);
        }
    }
}
