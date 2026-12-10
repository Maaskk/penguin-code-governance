import { useEffect, useRef } from "react";
import { editor } from "monaco-editor/editor/editor.api.js";
import EditorWorker from "monaco-editor/editor/editor.worker.js?worker";
Object.assign(self, {
  MonacoEnvironment: { getWorker: () => new EditorWorker() },
});
export default function SourceEditor({
  text,
  start,
}: {
  text: string;
  start: number;
}) {
  const container = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!container.current) return;
    const model = editor.createModel(text, "plaintext");
    const view = editor.create(container.current, {
      model,
      theme: "vs-dark",
      readOnly: true,
      domReadOnly: true,
      automaticLayout: true,
      lineNumbers: (n) => String(start + n - 1),
      minimap: { enabled: false },
      scrollBeyondLastLine: false,
      folding: false,
      ariaLabel: "Verified source excerpt",
      tabFocusMode: true,
      contextmenu: false,
      wordWrap: "on",
    });
    return () => {
      view.dispose();
      model.dispose();
    };
  }, [text, start]);
  return <div ref={container} className="source-editor" />;
}
