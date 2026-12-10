import { useNavigate } from "react-router-dom";
import { enc, useRead, type Run } from "./api";
export function ContextSelector() {
  const { data, error } = useRead<Run[]>("/api/runs?limit=20"),
    navigate = useNavigate();
  return (
    <label className="context-select">
      <span>Revision</span>
      <select
        aria-label="Open a recent authorized scan"
        value=""
        onChange={(e) =>
          e.target.value === "all"
            ? navigate("/scans")
            : navigate("/runs/" + enc(e.target.value))
        }
      >
        <option value="">
          {error ? "Scans unavailable" : data ? "Select scan" : "Loading…"}
        </option>
        {data?.map((r) => (
          <option key={r.id} value={r.id}>
            {r.repo} · {r.commit.slice(0, 8)}
          </option>
        ))}
        <option value="all">Browse scan history</option>
      </select>
    </label>
  );
}
