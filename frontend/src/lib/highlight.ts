/**
 * Minimal, dependency-free tokenizer for verified source excerpts.
 * Exact bytes are evidence: the concatenated token texts always equal the
 * input line. Import-free so node --test can load it directly.
 */

export type TokenKind =
  | "kw"
  | "str"
  | "com"
  | "num"
  | "type"
  | "fn"
  | "op"
  | "plain";
export interface Token {
  kind: TokenKind;
  text: string;
}
export type Language = "java" | "python" | "js" | "go" | "generic";
export interface LineState {
  inBlockComment?: boolean;
}

const words = (s: string) => new Set(s.split(" "));
const KEYWORDS: Record<Language, Set<string>> = {
  java: words(
    "abstract assert boolean break byte case catch char class const continue default do double else enum extends final finally float for if implements import instanceof int interface long native new null package private protected public return short static super switch synchronized this throw throws transient try var void volatile while true false",
  ),
  python: words(
    "and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield None True False self",
  ),
  js: words(
    "async await break case catch class const continue debugger default delete do else export extends false finally for from function if import in instanceof let new null of return static super switch this throw true try typeof undefined var void while with yield interface type",
  ),
  go: words(
    "break case chan const continue default defer else fallthrough for func go goto if import interface map package range return select struct switch type var nil true false",
  ),
  generic: new Set(),
};

export function languageFor(path: string): Language {
  const ext = /\.([A-Za-z0-9]+)$/.exec(path)?.[1]?.toLowerCase() ?? "";
  if (ext === "java" || ext === "kt" || ext === "scala") return "java";
  if (ext === "py" || ext === "pyi") return "python";
  if (["js", "jsx", "ts", "tsx", "mjs", "cjs"].includes(ext)) return "js";
  if (ext === "go") return "go";
  return "generic";
}

const IDENT = /[A-Za-z_$][A-Za-z0-9_$]*/y;
const NUMBER =
  /(?:0[xX][0-9a-fA-F_]+|\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?)[lLfFdDjJ]?/y;
const OPS = "+-*/%=<>!&|^~?:;,.()[]{}@";

function readString(line: string, start: number): number {
  const quote = line[start];
  const triple = line.startsWith(quote.repeat(3), start);
  const close = triple ? quote.repeat(3) : quote;
  let i = start + close.length;
  while (i < line.length) {
    if (line[i] === "\\") {
      i += 2;
      continue;
    }
    if (line.startsWith(close, i)) return i + close.length;
    i++;
  }
  return line.length;
}

export function tokenizeLine(
  line: string,
  lang: Language,
  state: LineState = {},
): { tokens: Token[]; state: LineState } {
  const tokens: Token[] = [];
  const push = (kind: TokenKind, text: string) => {
    if (!text) return;
    const last = tokens[tokens.length - 1];
    if (last && last.kind === kind) last.text += text;
    else tokens.push({ kind, text });
  };
  const cStyle = lang === "java" || lang === "js" || lang === "go";
  const lineComment = lang === "python" ? "#" : cStyle ? "//" : null;
  let inBlock = cStyle && state.inBlockComment === true;
  let i = 0;
  while (i < line.length) {
    if (inBlock) {
      const end = line.indexOf("*/", i);
      const stop = end < 0 ? line.length : end + 2;
      push("com", line.slice(i, stop));
      inBlock = end < 0;
      i = stop;
      continue;
    }
    const c = line[i];
    if (lineComment && line.startsWith(lineComment, i)) {
      push("com", line.slice(i));
      break;
    }
    if (cStyle && line.startsWith("/*", i)) {
      inBlock = true;
      push("com", "/*");
      i += 2;
      continue;
    }
    if (c === '"' || c === "'" || (c === "`" && lang !== "python")) {
      const end = readString(line, i);
      push("str", line.slice(i, end));
      i = end;
      continue;
    }
    NUMBER.lastIndex = i;
    if (/\d/.test(c) && NUMBER.exec(line)) {
      push("num", line.slice(i, NUMBER.lastIndex));
      i = NUMBER.lastIndex;
      continue;
    }
    IDENT.lastIndex = i;
    if (IDENT.exec(line)) {
      const end = IDENT.lastIndex;
      const word = line.slice(i, end);
      const kind: TokenKind = KEYWORDS[lang].has(word)
        ? "kw"
        : /^\s*\(/.test(line.slice(end))
          ? "fn"
          : /^[A-Z]/.test(word)
            ? "type"
            : "plain";
      push(kind, word);
      i = end;
      continue;
    }
    push(OPS.includes(c) ? "op" : "plain", c);
    i++;
  }
  return { tokens, state: { inBlockComment: inBlock } };
}
