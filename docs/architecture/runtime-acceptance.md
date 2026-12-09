# First actual Penguin container acceptance

Operator accepted a2c8528: 212 tests, 39 suites, no skips; release evidence, recovery and packaged rollback verified. Use the existing private gate directory product-pr-_4dezk08. No need to rerun the entire offline gate just to build that revision.

From the updated trusted integration checkout:

    python -m unittest discover -s tests -p test_runtime_acceptance.py -v
    python -m benchmark.runtime_acceptance --accepted-gate "$HOME/.penguin-experiments/product-pr-_4dezk08"

Default verifies the exact prior manifest, suite order and synthetic checkpoint; no Docker contact. Explicit --build-and-smoke --allow-build-downloads stages only accepted Git blobs (the Dockerfile and its declared COPY inputs) in a new private directory and builds the unchanged Dockerfile, with no tag or deployment. The registry base image, apt and pip dependencies may be downloaded: the base tag and dependency resolution are not fully locked. No paid model calls. The build log and candidate image ID are private; do not paste full logs. Alternatively provide --existing-image-id sha256:EXACT_ID instead of the two build flags. The trusted image must have the declared nonroot user, workdir, command and no declared volumes or entrypoint. The smoke pins the local Unix Docker endpoint, verifies exact application file hashes, and tests actual internal HTTP with the synthetic database; never mounts host data, publishes ports or connects external networks. It removes only its disposable container. The new candidate image/build cache may remain locally. A successful receipt is not production deployment or a signed image attestation. Docker daemon free storage and build availability are unverified. Dojo installation is not included.

First operator build succeeded, exact image sha256:17d95f41d3050d08119efd9d796d5c6d21714af854d548c0bcc04ffff7ec18a2. Smoke failed with CalledProcessError; no root cause established. Retry with --existing-image-id to avoid rebuild/download. Probe now reports ordered phase markers, exit code and an allowlisted exception/daemon diagnostic; arbitrary stderr never printed or stored. Failure remains incomplete. No production approval.

Second operator smoke reached payload stage and failed with PermissionError. The previous runner created root-owned COPY inputs at 0600 under umask 077. Explicit 0644 modes are now applied only to exact tracked build blobs inside 0700 directories. Rebuild the accepted revision (Docker cache can reuse dependency layers); no user escalation or mutation of the old image. The new image still needs actual HTTP acceptance.
