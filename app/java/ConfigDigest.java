import com.sun.source.tree.*;
import com.sun.source.util.*;
import javax.tools.*;
import java.io.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.stream.Stream;

/** Read-only Java source inspection. Parse trees only; no target build or annotation processing. */
public final class ConfigDigest {
    record Fact(String value, String key, String resource, String digest, long loadLine, long readLine) {}
    record Resource(Properties properties, String path, String digest, long loadLine) {}
    static int files, diagnostics, observations;
    static final Set<String> WEAK = Set.of("MD2","MD5","SHA","SHA1");

    static String literal(ExpressionTree t) {
        return t instanceof LiteralTree lit && lit.getValue() instanceof String s ? s : null;
    }
    static String method(MethodInvocationTree call) {
        return call.getMethodSelect() instanceof MemberSelectTree m ? m.getIdentifier().toString() : "";
    }
    static String receiver(MethodInvocationTree call) {
        return call.getMethodSelect() instanceof MemberSelectTree m ? m.getExpression().toString() : "";
    }
    static void emit(Object... fields) {
        var values = new ArrayList<String>();
        for (Object f : fields) values.add(String.valueOf(f).replace("%","%25").replace("\t","%09").replace("\n","%0A").replace("\r","%0D"));
        System.out.println(String.join("\t",values));
    }

    static class Inspector extends TreePathScanner<Void,Void> {
        final Path root, source, resources;
        final CompilationUnitTree unit;
        final SourcePositions positions;
        final Set<String> imports = new HashSet<>();
        Inspector(Path root, Path source, Path resources, CompilationUnitTree unit, Trees trees) {
            this.root=root; this.source=source; this.resources=resources; this.unit=unit;
            this.positions=trees.getSourcePositions();
            for (var imp:unit.getImports()) imports.add(imp.getQualifiedIdentifier().toString());
        }
        long line(Tree tree) { return unit.getLineMap().getLineNumber(positions.getStartPosition(unit, tree)); }
        boolean type(String expr, String fqn) {
            return fqn.equals(expr) || (imports.contains(fqn) && fqn.substring(fqn.lastIndexOf('.')+1).equals(expr));
        }
        Resource load(MethodInvocationTree call, StatementTree st) throws Exception {
            if (!method(call).equals("load") || call.getArguments().size()!=1 ||
                !(call.getArguments().get(0) instanceof MethodInvocationTree stream) ||
                !method(stream).equals("getResourceAsStream") || stream.getArguments().size()!=1) return null;
            String name = literal(stream.getArguments().get(0));
            if (name==null || name.isBlank() || name.contains("\\") || name.contains("..")) return null;
            String loader = receiver(stream);
            if (loader.equals("this.getClass().getClassLoader()") || loader.equals("getClass().getClassLoader()")) {
                if (name.startsWith("/")) return null;
            } else if (loader.equals("this.getClass()") || loader.equals("getClass()")) {
                if (name.startsWith("/")) name=name.substring(1);
                else if (unit.getPackageName()!=null) name=unit.getPackageName().toString().replace('.','/')+"/"+name;
            } else return null;
            Path path=resources.resolve(name).normalize();
            if (!path.startsWith(resources) || !Files.isRegularFile(path) || !path.toRealPath().equals(path) || Files.size(path)>1048576) return null;
            byte[] bytes=Files.readAllBytes(path);
            Properties props=new Properties();
            props.load(new ByteArrayInputStream(bytes));
            return new Resource(props,root.relativize(path).toString(),HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)),line(st));
        }
        @Override public Void visitBlock(BlockTree block, Void unused) {
            // Track only uninterrupted straight-line local statements. Barriers invalidate all bindings.
            Set<String> fresh=new HashSet<>();
            Map<String,Resource> loaded=new HashMap<>();
            Map<String,Fact> values=new HashMap<>();
            for (StatementTree st:block.getStatements()) {
                VariableTree var=st instanceof VariableTree v ? v : null;
                ExpressionTree expr=var!=null ? var.getInitializer() : st instanceof ExpressionStatementTree e ? e.getExpression() : null;
                if (var!=null && expr instanceof NewClassTree n && n.getArguments().isEmpty() &&
                    n.getClassBody()==null && type(n.getIdentifier().toString(),"java.util.Properties")) {
                    fresh.add(var.getName().toString()); continue;
                }
                if (expr instanceof MethodInvocationTree call) {
                    String object=receiver(call);
                    if (var==null && fresh.remove(object) && method(call).equals("load")) {
                        try {Resource res=load(call,st); if(res!=null) loaded.put(object,res);}
                        catch(Exception ex) {diagnostics++;}
                        continue;
                    }
                    if (var!=null && loaded.containsKey(object) && method(call).equals("getProperty") &&
                        (call.getArguments().size()==1 || call.getArguments().size()==2)) {
                        String key=literal(call.getArguments().get(0));
                        String fallback=call.getArguments().size()==2 ? literal(call.getArguments().get(1)) : null;
                        if (key!=null && (call.getArguments().size()==1 || fallback!=null)) {
                            Resource res=loaded.get(object);
                            String value=res.properties().getProperty(key,fallback);
                            if (value!=null) values.put(var.getName().toString(),new Fact(value,key,res.path(),res.digest(),res.loadLine(),line(st)));
                        }
                        continue;
                    }
                    if (type(object,"java.security.MessageDigest") && method(call).equals("getInstance") && !call.getArguments().isEmpty()
                        && call.getArguments().get(0) instanceof IdentifierTree id && values.containsKey(id.getName().toString())) {
                        Fact f=values.get(id.getName().toString());
                        String alg=f.value().toUpperCase(Locale.ROOT).replace("-","");
                        // A non-listed value is merely outside this policy, not a safety judgment.
                        emit(root.relativize(source),line(st),f.loadLine(),f.readLine(),f.resource(),f.digest(),f.key(),
                             WEAK.contains(alg) ? "weak_digest_candidate" : "outside_weak_list");
                        observations++;
                    }
                }
                fresh.clear(); loaded.clear(); values.clear();
            }
            return super.visitBlock(block,unused);
        }
    }
    public static void main(String[] args) throws Exception {
        if (args.length!=2) throw new IllegalArgumentException("Usage: java ConfigDigest.java SNAPSHOT RESOURCE_ROOT_RELATIVE");
        Path root=Path.of(args[0]).toRealPath(), resources=root.resolve(args[1]).normalize();
        if (!resources.startsWith(root) || !Files.isDirectory(resources) || !resources.equals(resources.toRealPath()))
            throw new IllegalArgumentException("Resource root must be inside snapshot");
        JavaCompiler compiler=ToolProvider.getSystemJavaCompiler();
        try (StandardJavaFileManager fm=compiler.getStandardFileManager(null,null,java.nio.charset.StandardCharsets.UTF_8);
             Stream<Path> tree=Files.walk(root)) {
            List<Path> paths=tree.filter(p->Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS) && p.toString().endsWith(".java")).sorted().toList();
            for(int start=0;start<paths.size();start+=100) {
                var batch=paths.subList(start,Math.min(start+100,paths.size()));
                DiagnosticCollector<JavaFileObject> problems=new DiagnosticCollector<>();
                JavacTask task=(JavacTask)compiler.getTask(null,fm,problems,List.of("-proc:none"),null,fm.getJavaFileObjectsFromPaths(batch));
                Trees trees=Trees.instance(task);
                var units=new ArrayList<CompilationUnitTree>();
                for (var unit:task.parse()) units.add(unit);
                Set<java.net.URI> invalid=new HashSet<>();
                for(var d:problems.getDiagnostics()) if(d.getKind()==Diagnostic.Kind.ERROR) {
                    diagnostics++; if(d.getSource()!=null) invalid.add(d.getSource().toUri());
                }
                for(var unit:units) {
                    var uri=unit.getSourceFile().toUri();
                    if(invalid.contains(uri)) continue;
                    new Inspector(root,Path.of(uri),resources,unit,trees).scan(unit,null); files++;
                }
            }
        }
        System.err.printf("parsed_java_files=%d diagnostics=%d config_observations=%d%n",files,diagnostics,observations);
        if(diagnostics>0) System.exit(2);
    }
}
