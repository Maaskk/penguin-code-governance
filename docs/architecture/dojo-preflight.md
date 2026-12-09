# Disposable DefectDojo readiness

Run from the trusted local Penguin checkout:

    python -m app.dojo_preflight --directory "$HOME/.penguin-experiments"

The command inventories the selected local Unix-socket Docker daemon, Compose version, allocated CPU/RAM, architecture and host filesystem free space. It refuses TCP/SSH Docker contexts. No images pulled, containers started, credentials sent, service checked or installation attempted. The planning thresholds (2 CPUs, 8 GiB allocated memory, 20 GiB host free) are conservative project choices for deciding whether to investigate an isolated local pilot; meeting them is not a deployment guarantee. Host free disk is not Docker Desktop VM storage free; allocated memory is not available memory. DefectDojo's official open-source production guidance recommends 2 vCPUs, 8 GB RAM and 10 GB disk with a separate database; the bundled local database has additional requirements. Debian AMD64 is the officially supported and integration-tested platform; Debian ARM64 images are unit-tested, not upstream integration-tested.

Official references:
- https://docs.defectdojo.com/get_started/open_source/running-in-production/
- https://docs.defectdojo.com/get_started/open_source/installation/

If the inventory passes, the next separately authorized task is to select and pin an upstream open-source release, inspect its effective Compose config, require isolated project volumes and literal loopback web binding, budget Docker VM space, review the exact image pulls and start a disposable instance. No public exposure, production or VPS changes. Create a dedicated synthetic product and engagement, obtain an instance-specific token, then use app.dojo_pilot with the existing persistent outbox. Do not upload private reports or real credentials. Never use a production tunnel for this test.
