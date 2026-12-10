# Bytecode fixture runtime correction

Run 48641976730, SpotBugs job 149493694306, reported
Unsupported class file major version 69 while reading java/lang/Object
and java/lang/Exception. This is Java 25's runtime library, not the
fixture's --release 11 class. Pin the runner's Java 17 toolchain and
verify both java and javac major version before invoking the exact
FindSecBugs 1.14.0 / SpotBugs 4.9.3 distribution. Keep the authored
fixture diagnostics on failures. No claim of acceptance until CI passes.
Run 48641630006 both environments: 76/76 tests each.
