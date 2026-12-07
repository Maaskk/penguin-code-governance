"""Read-only Docker preflight for a trusted set of pinned scanner images."""
import subprocess


def check_images(images):
    def inspect(args):
        try:
            result = subprocess.run(args, capture_output=True, timeout=15, check=False)
            return result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    if not inspect(["docker", "info", "--format", "{{.ServerVersion}}"]):
        return {"status": "blocked", "reason": "docker_unavailable", "missing_images": []}
    missing = [image for image in images.values()
               if not inspect(["docker", "image", "inspect", image])]
    return {"status": "blocked" if missing else "ready",
            "reason": "missing_pinned_images" if missing else "images_available",
            "missing_images": missing}
