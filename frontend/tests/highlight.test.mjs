import assert from "node:assert/strict";
import { test } from "node:test";
import { languageFor, tokenizeLine } from "../src/lib/highlight.ts";

const join = (tokens) => tokens.map((t) => t.text).join("");
const kinds = (line, lang, state) =>
  tokenizeLine(line, lang, state).tokens.map((t) => [t.kind, t.text]);

test("token texts reproduce every line byte for byte", () => {
  const lines = [
    [
      `        String sql = "SELECT id, total FROM invoices WHERE customer = '" + customerId + "'";`,
      "java",
    ],
    [`    assert user.is_admin, "admin required"`, "python"],
    ["\tpublic static byte[] f(byte[] c) throws X {  ", "java"],
    [
      '        MessageDigest digest = MessageDigest.getInstance("MD5");',
      "java",
    ],
    [`x = 'it\\'s' # trailing comment   `, "python"],
    [`const a = \`t\${1}\` /* open`, "js"],
    ["", "generic"],
    ["weird \u0000 bytes ✓ 0x1F 3.14e-2L", "go"],
    [`"unterminated \\" string`, "java"],
  ];
  for (const [line, lang] of lines)
    assert.equal(join(tokenizeLine(line, lang).tokens), line, line);
});

test("classifies keywords, strings, types, functions and comments", () => {
  const java = kinds(`    return statement.executeQuery(sql); // run`, "java");
  assert.deepEqual(java[0], ["plain", "    "]);
  assert.deepEqual(java[1], ["kw", "return"]);
  assert.ok(java.some(([k, t]) => k === "fn" && t === "executeQuery"));
  assert.deepEqual(java[java.length - 1], ["com", "// run"]);
  const decl = kinds(`String sql = "SELECT 1";`, "java");
  assert.deepEqual(decl[0], ["type", "String"]);
  assert.ok(decl.some(([k, t]) => k === "str" && t === '"SELECT 1"'));
  const py = kinds(`    assert user.is_admin, "admin required"`, "python");
  assert.ok(py.some(([k, t]) => k === "kw" && t === "assert"));
  assert.ok(py.some(([k, t]) => k === "str" && t === '"admin required"'));
  assert.ok(kinds("def f(x): # note", "python").some(([k]) => k === "com"));
  assert.ok(
    kinds("n = 42", "python").some(([k, t]) => k === "num" && t === "42"),
  );
  assert.ok(!kinds("def x", "generic").some(([k]) => k === "kw"));
});

test("block comments carry state across lines", () => {
  const first = tokenizeLine("int a = 1; /* starts", "java");
  assert.equal(first.state.inBlockComment, true);
  const middle = tokenizeLine("  still comment", "java", first.state);
  assert.deepEqual(
    middle.tokens.map((t) => t.kind),
    ["com"],
  );
  const last = tokenizeLine("  ends */ return b;", "java", middle.state);
  assert.equal(last.state.inBlockComment, false);
  assert.deepEqual(last.tokens[0], { kind: "com", text: "  ends */" });
  assert.ok(last.tokens.some((t) => t.kind === "kw" && t.text === "return"));
  assert.equal(join(last.tokens), "  ends */ return b;");
  assert.equal(tokenizeLine("/* x */", "python").state.inBlockComment, false);
});

test("languageFor maps file extensions", () => {
  assert.equal(languageFor("src/main/java/A.java"), "java");
  assert.equal(languageFor("app/admin.py"), "python");
  assert.equal(languageFor("web/a.ts"), "js");
  assert.equal(languageFor("web/a.js"), "js");
  assert.equal(languageFor("web/A.tsx"), "js");
  assert.equal(languageFor("cmd/main.go"), "go");
  assert.equal(languageFor("config/application.properties"), "generic");
  assert.equal(languageFor("Makefile"), "generic");
});
