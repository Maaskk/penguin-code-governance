# Dedicated disposable DefectDojo installation

The operator has allocated 12 GB to Docker Desktop, but must rerun the actual
preflight. No install has been performed by the assistant.

First resolve and render a fresh plan using app.dojo_release_prepare. The plan
directory must not exist. The app.dojo_install CLI requires a successful plan
and explicit disposable-install and image-download authorization. It rechecks
the source template, plan/effective hashes, current Compose rendering, local
Unix Docker context, AMD64 platform, fresh resource budget, project labels,
dedicated volume/network names and two free literal-loopback ports. It estimates
Docker root filesystem free bytes with the previously accepted local Penguin
image, isolated, unprivileged and no pull; this is not a guarantee of capacity
in each volume. The conservative 20 GiB estimate must pass in addition to
the host-disk, CPU and memory budgets. The image must still exist locally.

Pull only the four exact pinned image references, inspect their platform and
digest identities, revalidate the plan and start only the dedicated project
with no build and no implicit pull. Verify all seven service states (initializer
exited zero, six running) and an unauthenticated loopback API 401/403. This does
not prove parser behavior, authenticate the operator, or guarantee egress
isolation. The receipt is local evidence, not signed provenance.

Installation is single-attempt. A private installation/receipt.json records
the last phase; pull.log and up.log may contain private operational information.
Never paste those logs, compose.json or effective.json. If incomplete, inspect
the dedicated project; do not rerun or remove unrelated resources. No automatic
cleanup, deletion, service replacement, production data, or VPS access.

After a successful install, use the admin username/password in the private
compose.json initializer environment; do not send them to ChatGPT. Browser
URL is the reported literal loopback URL. The API token is created/obtained
locally, then used for the explicitly authorized accepted synthetic SARIF
pilot only. Never export actual private PR reports to DefectDojo in this pilot.
