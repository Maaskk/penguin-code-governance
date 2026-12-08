"""Read-only OpenRouter key metadata. Never calls an inference endpoint."""
import http.client
import json
import os


def inspect_key():
    key = os.getenv("OPENROUTER_API_KEY")
    if not key:
        return {"status": "key_missing"}
    conn = http.client.HTTPSConnection("openrouter.ai", timeout=15)
    try:
        conn.request("GET", "/api/v1/key", headers={"Authorization": "Bearer " + key})
        response = conn.getresponse()
        if response.status != 200:
            return {"status": "metadata_unavailable", "http_status": response.status}
        raw = response.read(65537)
        if len(raw) > 65536:
            return {"status": "metadata_invalid"}
        data = json.loads(raw)["data"]
        safe = {"status": "authenticated", "inference_requests": 0}
        for name in ("is_free_tier", "usage", "usage_daily", "limit", "limit_remaining"):
            value = data.get(name)
            if name == "is_free_tier":
                if type(value) is bool:
                    safe[name] = value
            elif value is None or type(value) in (int, float):
                safe[name] = value
        return safe
    except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError, AttributeError):
        return {"status": "metadata_unavailable"}
    finally:
        conn.close()


if __name__ == "__main__":
    print(json.dumps(inspect_key(), indent=2))
