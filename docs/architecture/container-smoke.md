# Actual isolated container smoke (opt-in)

The 4c74188 release rehearsal validated two exact Python application payloads without Docker. This new smoke tests a pre-existing, explicitly trusted local image by its full sha256 image ID. It checks /app Python/HTML files against the exact candidate Git commit, starts uvicorn inside the container on internal loopback, verifies real HTTP authorization, PR and product review receipts, stale edits, and an eighth-to-ninth synthetic event continuation. The source must be the eight-event synthetic collaboration-recovery/restored.sqlite checkpoint; no production database or private report is authorized. The source is streamed via stdin, copied into private tmpfs and discarded with the disposable container. No host mount or published port, no network, no pulls, no model, nonroot uid 65534, read-only root, resource limits. Cleanup targets only the uniquely named smoke container. This tests a trusted candidate image, not malicious image isolation or production deployment.

The offline regression suite checks command construction and fail-closed paths; actual runtime is not exercised unless explicitly invoked. Build/pull is not part of this tool; candidate image creation remains separately authorized. Use an existing image built from the exact candidate's trusted deploy/Dockerfile; a stale image will fail file identity checks.

    python -m benchmark.container_smoke --image-id sha256:EXACT_ID --source PRIVATE_GATE_DIR/collaboration-recovery/restored.sqlite --commit EXACT_ENGINE_COMMIT --authorize-disposable-container

No production cutover, no main merge, no VPS change. Actual live parser acceptance for DefectDojo is separate.
