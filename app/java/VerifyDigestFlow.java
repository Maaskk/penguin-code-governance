import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.nio.file.*;
import java.util.*;

/** Independent parse-only local flow witness. Never builds or executes target code. */
public final class VerifyDigestFlow {
    static String literal(ExpressionTree e) {
        return e instanceof LiteralTree l && l.getValue() instanceof String s ? s : null;
    }
    static ExpressionTree unwrap(ExpressionTree e) {
        while (e instanceof ParenthesizedTree p) e = p.getExpression();
        return e;
    }
    static String name(ExpressionTree e) {
        e = unwrap(e);
        return e instanceof IdentifierTree id ? id.getName().toString() : null;
    }
    static String receiver(MethodInvocationTree c) {
        return c.getMethodSelect() instanceof MemberSelectTree m ? m.getExpression().toString() : "";
    }
    static String method(MethodInvocationTree c) {
        return c.getMethodSelect() instanceof MemberSelectTree m ? m.getIdentifier().toString() : "";
    }
    static ExpressionTree expression(StatementTree s) {
        return s instanceof VariableTree v ? v.getInitializer() :
               s instanceof ExpressionStatementTree e ? e.getExpression() : null;
    }
    static class Witness extends TreeScanner<Void,Void> {
        final CompilationUnitTree unit;
        final SourcePositions positions;
        final long load, read, sink;
        final String key, resource;
        final Set<String> imports = new HashSet<>();
        final List<String> results = new ArrayList<>();
        boolean shadowed;
        static final Set<String> SENSITIVE_NAMES = Set.of("java", "Properties", "MessageDigest", "String");
        Witness(CompilationUnitTree u, SourcePositions p, long l, long r, long s, String k, String res) {
            unit=u; positions=p; load=l; read=r; sink=s; key=k; resource=res;
            for (var i:u.getImports()) if (!i.isStatic()) imports.add(i.getQualifiedIdentifier().toString());
        }
        long line(Tree t) {return unit.getLineMap().getLineNumber(positions.getStartPosition(unit,t));}
        boolean type(String t,String qualified) {
            return t.equals(qualified) || (imports.contains(qualified) && t.equals(qualified.substring(qualified.lastIndexOf('.')+1)));
        }
        boolean stringType(VariableTree v) {
            return v.getType()!=null && Set.of("String","java.lang.String").contains(v.getType().toString());
        }
        String resourceName(MethodInvocationTree c) {
            if (!method(c).equals("getResourceAsStream") || c.getArguments().size()!=1) return null;
            String n=literal(c.getArguments().get(0));
            if(n==null || !n.matches("/?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*") ||
               Arrays.stream(n.split("/")).anyMatch(x->x.equals(".")||x.equals(".."))) return null;
            String obj=receiver(c);
            if (Set.of("this.getClass().getClassLoader()","getClass().getClassLoader()").contains(obj))
                return n.startsWith("/") ? null : n;
            if (!Set.of("this.getClass()","getClass()").contains(obj)) return null;
            if(n.startsWith("/")) return n.substring(1);
            return unit.getPackageName()==null ? n : unit.getPackageName().toString().replace('.','/')+"/"+n;
        }
        // Track only aliases of the named lookup or independent literal values.
        String origin(ExpressionTree e,Map<String,String> facts) {
            e=unwrap(e);
            if(literal(e)!=null) return "literal";
            String id=name(e);
            return id==null ? null : facts.get(id);
        }
        String check(List<? extends StatementTree> ss,int i,int j,int k) {
            if(i==0 || j!=i+1 || k<=j) return "insufficient_evidence:unsupported_statement_order";
            if (!(ss.get(i-1) instanceof VariableTree props) || props.getType()==null ||
                !type(props.getType().toString(),"java.util.Properties") ||
                !(props.getInitializer() instanceof NewClassTree n) ||
                !type(n.getIdentifier().toString(),"java.util.Properties") || !n.getArguments().isEmpty() ||
                n.getClassBody()!=null || n.getEnclosingExpression()!=null)
                return "insufficient_evidence:fresh_properties_not_established";
            String variable=props.getName().toString();
            if (!(ss.get(i) instanceof ExpressionStatementTree) ||
                !(expression(ss.get(i)) instanceof MethodInvocationTree loader) ||
                !method(loader).equals("load") || !receiver(loader).equals(variable) ||
                loader.getArguments().size()!=1 ||
                !(loader.getArguments().get(0) instanceof MethodInvocationTree stream))
                return "insufficient_evidence:unsupported_resource_load";
            String actualResource=resourceName(stream);
            if(actualResource==null) return "insufficient_evidence:unsupported_resource_resolution";
            if(!resource.equals(actualResource)) return "contradicted:resource_path_mismatch";
            if (!(ss.get(j) instanceof VariableTree v) || !stringType(v) ||
                !(v.getInitializer() instanceof MethodInvocationTree lookup) ||
                !method(lookup).equals("getProperty") || !receiver(lookup).equals(variable) ||
                lookup.getArguments().isEmpty() || lookup.getArguments().size()>2 ||
                (lookup.getArguments().size()==2 && literal(lookup.getArguments().get(1))==null))
                return "insufficient_evidence:unsupported_property_read";
            String actualKey=literal(lookup.getArguments().get(0));
            if(actualKey==null) return "insufficient_evidence:dynamic_property_key";
            if(!actualKey.equals(key)) return "contradicted:property_key_mismatch";
            Map<String,String> facts=new HashMap<>();
            facts.put(v.getName().toString(),"property");
            for(int m=j+1;m<k;m++) {
                StatementTree st=ss.get(m);
                String target, from;
                if(st instanceof VariableTree alias && stringType(alias)) {
                    target=alias.getName().toString(); from=origin(alias.getInitializer(),facts);
                    if(facts.containsKey(target)) return "insufficient_evidence:ambiguous_local";
                } else if(st instanceof ExpressionStatementTree e && e.getExpression() instanceof AssignmentTree a) {
                    target=name(a.getVariable()); from=origin(a.getExpression(),facts);
                    if(target==null || !facts.containsKey(target)) return "insufficient_evidence:unsupported_assignment";
                } else return "insufficient_evidence:intervening_statement";
                if(from==null) return "insufficient_evidence:unknown_value";
                facts.put(target,from);
            }
            if(!(expression(ss.get(k)) instanceof MethodInvocationTree call) ||
               !type(receiver(call),"java.security.MessageDigest") || !method(call).equals("getInstance") ||
               call.getArguments().isEmpty() || call.getArguments().size()>2 ||
               (call.getArguments().size()==2 && literal(call.getArguments().get(1))==null))
                return "insufficient_evidence:unsupported_digest_call";
            String value=origin(call.getArguments().get(0),facts);
            if("property".equals(value)) return "supported:local_flow_witness";
            if("literal".equals(value)) return "contradicted:independent_literal_at_sink";
            return "insufficient_evidence:unresolved_sink_argument";
        }
        @Override public Void visitClass(ClassTree node,Void ignored) {
            shadowed |= SENSITIVE_NAMES.contains(node.getSimpleName().toString());
            return super.visitClass(node,ignored);
        }
        @Override public Void visitVariable(VariableTree node,Void ignored) {
            shadowed |= SENSITIVE_NAMES.contains(node.getName().toString());
            return super.visitVariable(node,ignored);
        }
        @Override public Void visitTypeParameter(TypeParameterTree node,Void ignored) {
            shadowed |= SENSITIVE_NAMES.contains(node.getName().toString());
            return super.visitTypeParameter(node,ignored);
        }
        @Override public Void visitBlock(BlockTree block,Void ignored) {
            var ss=block.getStatements();
            int i=-1,j=-1,k=-1; boolean duplicate=false;
            for(int m=0;m<ss.size();m++) {
                long l=line(ss.get(m));
                if(l==load){duplicate|=i!=-1;i=m;}
                if(l==read){duplicate|=j!=-1;j=m;}
                if(l==sink){duplicate|=k!=-1;k=m;}
            }
            if(i>=0 && j>=0 && k>=0) results.add(duplicate ? "insufficient_evidence:ambiguous_line" : check(ss,i,j,k));
            return super.visitBlock(block,ignored);
        }
    }
    public static void main(String[] args) throws Exception {
        if(args.length!=6) throw new IllegalArgumentException("Expected source, load, read, sink, key, resource");
        long l=Long.parseLong(args[1]),r=Long.parseLong(args[2]),s=Long.parseLong(args[3]);
        if(!(l<r && r<s)){System.out.println("insufficient_evidence:ambiguous_line_order");return;}
        JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();
        if(compiler==null) throw new IllegalStateException("JDK required");
        DiagnosticCollector<JavaFileObject> problems=new DiagnosticCollector<>();
        try(var fm=compiler.getStandardFileManager(problems,null,java.nio.charset.StandardCharsets.UTF_8)) {
            JavacTask task=(JavacTask)compiler.getTask(null,fm,problems,List.of("-proc:none"),null,
                fm.getJavaFileObjectsFromPaths(List.of(Path.of(args[0]))));
            List<CompilationUnitTree> units=new ArrayList<>();
            for(var unit:task.parse()) units.add(unit);
            if(problems.getDiagnostics().stream().anyMatch(d->d.getKind()==Diagnostic.Kind.ERROR) || units.size()!=1) {
                System.out.println("insufficient_evidence:parse_error");return;
            }
            var w=new Witness(units.get(0),Trees.instance(task).getSourcePositions(),l,r,s,args[4],args[5]);
            w.scan(units.get(0),null);
            System.out.println(w.shadowed ? "insufficient_evidence:possible_name_shadowing" :
                w.results.size()==1 ? w.results.get(0) : "insufficient_evidence:no_unique_local_block");
        }
    }
}
