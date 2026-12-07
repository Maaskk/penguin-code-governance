import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.nio.file.*;
import java.util.*;

/** Bounded syntactic may-dependency from collection reads to SQL arguments. */
public final class SqlReadFlow {
    static final Set<String> SINKS = Set.of("execute", "executeQuery", "executeUpdate", "executeLargeUpdate", "addBatch", "prepareStatement", "prepareCall", "batchUpdate", "query", "queryForObject", "queryForMap", "queryForRowSet", "queryForList", "update");
    static final Set<Tree.Kind> UPDATES = Set.of(Tree.Kind.PREFIX_INCREMENT, Tree.Kind.PREFIX_DECREMENT, Tree.Kind.POSTFIX_INCREMENT, Tree.Kind.POSTFIX_DECREMENT);
    static Set<Long> union(Set<Long> a, Set<Long> b) {
        Set<Long> out = new TreeSet<>(a); out.addAll(b); return out;
    }
    static void clear(Map<String,Set<Long>> env) { env.replaceAll((k,v)->Set.of()); }
    static boolean nestedWrites(Tree tree) {
        if(tree==null) return false;
        boolean[] found={false};
        new TreeScanner<Void,Void>() {
            @Override public Void visitAssignment(AssignmentTree t,Void v){found[0]=true;return null;}
            @Override public Void visitCompoundAssignment(CompoundAssignmentTree t,Void v){found[0]=true;return null;}
            @Override public Void visitUnary(UnaryTree t,Void v){if(UPDATES.contains(t.getKind())) found[0]=true;return super.visitUnary(t,v);}
        }.scan(tree,null);
        return found[0];
    }
    static class Inspector extends TreeScanner<Void,Void> {
        final CompilationUnitTree unit; final SourcePositions positions; final String file;
        final Set<Long> reads; final Map<Long,Integer> occurrences=new HashMap<>();
        Inspector(CompilationUnitTree unit,Trees trees,Set<Long> reads) {
            this.unit=unit; positions=trees.getSourcePositions(); file=Path.of(unit.getSourceFile().toUri()).getFileName().toString(); this.reads=reads;
        }
        long line(Tree t){return unit.getLineMap().getLineNumber(positions.getStartPosition(unit,t));}
        String method(MethodInvocationTree t){return t.getMethodSelect() instanceof MemberSelectTree m ? m.getIdentifier().toString() : "";}
        void index(){
            new TreeScanner<Void,Void>(){
                @Override public Void visitMethodInvocation(MethodInvocationTree t,Void v){
                    if(method(t).equals("get")) occurrences.merge(line(t),1,Integer::sum);
                    return super.visitMethodInvocation(t,v);
                }
            }.scan(unit,null);
        }
        Set<Long> deps(ExpressionTree e,Map<String,Set<Long>> env){
            if(e instanceof ParenthesizedTree p) return deps(p.getExpression(),env);
            if(e instanceof TypeCastTree c && Set.of("String","java.lang.String").contains(c.getType().toString())) return deps(c.getExpression(),env);
            if(e instanceof IdentifierTree i) return env.getOrDefault(i.getName().toString(),Set.of());
            if(e instanceof BinaryTree b && b.getKind()==Tree.Kind.PLUS) return union(deps(b.getLeftOperand(),env),deps(b.getRightOperand(),env));
            if(e instanceof MethodInvocationTree m && method(m).equals("get") && reads.contains(line(m)) && occurrences.getOrDefault(line(m),0)==1) return Set.of(line(m));
            return Set.of();
        }
        void inspectCall(ExpressionTree e,Map<String,Set<Long>> env){
            if(e instanceof MethodInvocationTree m && SINKS.contains(method(m)) && !m.getArguments().isEmpty()) {
                for(long read:deps(m.getArguments().get(0),env)) System.out.printf("%s\t%d\t%d\t%s%n",file,line(m),read,method(m));
            }
        }
        void branch(StatementTree st,Map<String,Set<Long>> env){
            if(st instanceof BlockTree b) block(b,env);
            else if(st!=null) statement(st,env,new HashSet<>());
        }
        void block(BlockTree b,Map<String,Set<Long>> env){
            Set<String> declared=new HashSet<>(); Map<String,Set<Long>> original=new HashMap<>(env);
            for(StatementTree st:b.getStatements()) statement(st,env,declared);
            for(String name:declared) {if(original.containsKey(name)) env.put(name,original.get(name));else env.remove(name);}
        }
        void statement(StatementTree st,Map<String,Set<Long>> env,Set<String> declared){
            if(st instanceof VariableTree v){
                String name=v.getName().toString(); ExpressionTree e=v.getInitializer();
                if(nestedWrites(e)) clear(env); else inspectCall(e,env);
                Set<Long> d=nestedWrites(e)?Set.of():deps(e,env);
                declared.add(name); env.put(name,Set.of("String","java.lang.String","var").contains(v.getType().toString())?d:Set.of());
            } else if(st instanceof ExpressionStatementTree x){
                ExpressionTree e=x.getExpression();
                if(e instanceof AssignmentTree a && a.getVariable() instanceof IdentifierTree i && env.containsKey(i.getName().toString()) && !nestedWrites(a.getExpression())){
                    inspectCall(a.getExpression(),env);env.put(i.getName().toString(),deps(a.getExpression(),env));
                }else if(nestedWrites(e)) clear(env);else inspectCall(e,env);
            } else if(st instanceof IfTree i && !nestedWrites(i.getCondition())){
                Map<String,Set<Long>> yes=new HashMap<>(env),no=new HashMap<>(env);
                branch(i.getThenStatement(),yes);branch(i.getElseStatement(),no);
                env.replaceAll((k,v)->union(yes.getOrDefault(k,Set.of()),no.getOrDefault(k,Set.of())));
            } else if(st instanceof TryTree t && t.getResources().isEmpty()){
                block(t.getBlock(),new HashMap<>(env)); clear(env);
            } else if(st instanceof BlockTree b) block(b,env);
            else clear(env);
        }
        @Override public Void visitMethod(MethodTree t,Void v){
            if(t.getBody()!=null){ Map<String,Set<Long>> env=new HashMap<>();for(VariableTree p:t.getParameters())env.put(p.getName().toString(),Set.of());block(t.getBody(),env); }
            return null;
        }
    }
    public static void main(String[] args)throws Exception{
        Map<String,Set<Long>> scope=new HashMap<>();
        for(String row:Files.readAllLines(Path.of(args[0]))){String[] fields=row.split("\t");scope.computeIfAbsent(fields[0],k->new HashSet<>()).add(Long.parseLong(fields[1]));}
        var compiler=ToolProvider.getSystemJavaCompiler();var diagnostics=new DiagnosticCollector<JavaFileObject>();
        try(var fm=compiler.getStandardFileManager(diagnostics,null,java.nio.charset.StandardCharsets.UTF_8)){
            var paths=Arrays.asList(args).subList(1,args.length);
            JavacTask task=(JavacTask)compiler.getTask(null,fm,diagnostics,List.of("-proc:none"),null,fm.getJavaFileObjectsFromStrings(paths));
            var units=new ArrayList<CompilationUnitTree>();for(var u:task.parse())units.add(u);
            if(units.size()!=paths.size()||diagnostics.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR))throw new IllegalArgumentException("Incomplete parse");
            Trees trees=Trees.instance(task);for(var u:units){String file=Path.of(u.getSourceFile().toUri()).getFileName().toString();var inspector=new Inspector(u,trees,scope.getOrDefault(file,Set.of()));inspector.index();inspector.scan(u,null);}
        }
    }
}
