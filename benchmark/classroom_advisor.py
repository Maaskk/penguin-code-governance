"""Optional Qwen review of synthetic classroom metadata only."""
import http.client
import json

MODEL = "qwen2.5:0.5b"
DIGEST = "a8b0c51577010a279d933d14c2a8ab4b268079d44c5c8830c0a93900f1827c67"
QUESTIONS = {
    "levels": {
        "justify_priority": "Comment justifier la priorité malgré les niveaux différents ?",
        "retain_both": "Pourquoi conserver les deux avis dans le dossier ?",
    },
    "provenance": {
        "locate_reports": "Comment relier chaque observation à son rapport SARIF ?",
        "review_location": "Pourquoi deux observations sur cette ligne forment-elles un seul cas ?",
    },
    "coverage": {
        "missing_evidence": "Quelle preuve manque pour conclure sur le contrôle ASVS ?",
        "review_scope": "Quelles limites de la revue faut-il signaler dans le rapport ?",
    },
}


def request(path, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", 11434, timeout=20)
    try:
        connection.request("GET" if body is None else "POST", path,
                           body=json.dumps(body) if body else None,
                           headers={"Content-Type": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError("Ollama unavailable")
        return json.loads(response.read(65536))
    finally:
        connection.close()


def advise(receipt, send=request):
    """Select a view, then use its result and human feedback to pick a question."""
    tags = send("/api/tags")["models"]
    if not any(m["name"] == MODEL and m["digest"] == DIGEST for m in tags):
        raise ValueError("Unexpected classroom model")
    calls = []

    def choose(role, context, options):
        schema = {"type": "object", "properties": {"choice": {"type": "string",
                  "enum": list(options)}}, "required": ["choice"], "additionalProperties": False}
        result = send("/api/generate", {
            "model": MODEL, "stream": False, "format": schema,
            "options": {"temperature": 0, "num_predict": 48, "num_ctx": 1024},
            "prompt": f"{role}\n{json.dumps(context)}\nChoose one of {list(options)} as JSON.",
        })
        if result["model"] != MODEL or result["done"] is not True or result["done_reason"] != "stop":
            raise ValueError("Incomplete generation")
        answer = json.loads(result["response"])
        if set(answer) != {"choice"} or answer["choice"] not in options:
            raise ValueError("Invalid choice")
        calls.append({"context": context, "choice": answer["choice"], "tokens": result["eval_count"]})
        return answer["choice"]

    levels = [row["severity"] for row in receipt["evidence"]]
    alternate = "coverage" if receipt["asvs"] else "provenance"
    view = choose(f"Review coordinator. Select levels for conflicting ratings or {alternate} for evidence review.",
                  {"ratings_disagree": len(set(levels)) > 1, "decision": receipt["decision"],
                   "asvs_incomplete": any(r["status"] == "insufficient_evidence" for r in receipt["asvs"])},
                  ["levels", alternate])
    facts = ({"levels": levels, "priority": receipt["priority"]} if view == "levels"
             else {"coverage": [r["status"] for r in receipt["asvs"]]})
    if view == "provenance":
        facts = {"reports": len(receipt["artifacts"]), "observations": len(levels)}
    action = choose("Teaching assistant. Pick a follow-up question for the human reviewer.",
                    {**facts, "decision": receipt["decision"]}, QUESTIONS[view])
    return {"model": MODEL, "digest": DIGEST, "calls": calls, "model_requests": len(calls),
            "question": QUESTIONS[view][action]}
