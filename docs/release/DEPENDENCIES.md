# Dependency and redistribution inventory

The release requirements and Python 3.12 constraints name the directly
selected and resolved Python packages. The generated CycloneDX inventory
covers the actual inspected server image and records package versions
and license metadata when discovered. Its manifest binds the inventory
to the exact local image ID. CycloneDX extraction does not resolve
ambiguous or missing license fields. The worker venv uses the separately
pinned Python constraints. Optional tools and hosted services are
outside the core image and the source delivery.

| Optional component | Reviewed reference and distribution treatment |
| --- | --- |
| CodeQL CLI | Honor the applicable CLI terms for each scope. The binary and query packs are excluded from the bundle. [CLI license](https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md) |
| SpotBugs 4.9.3 | Review LGPL terms and notices for the exact archive before any binary redistribution. [Release license](https://github.com/spotbugs/spotbugs/blob/4.9.3/LICENSE) |
| FindSecBugs 1.14.0 | Review its separate LGPL terms and notices. Do not assume the plugin has the same terms as the host. [Plugin license](https://github.com/find-sec-bugs/find-sec-bugs/blob/version-1.14.0/LICENSE) |
| Syft 1.51.0 | Used to extract the candidate image inventory. The command-line binary is excluded. [Syft license](https://github.com/anchore/syft/blob/v1.51.0/LICENSE) |
| Remaining adapters | Runtime inputs are operator-supplied. The release manifest links the historical versioned receipts and upstream license references. |

The reviewed tree has no repository-wide LICENSE or NOTICE. The owner
must settle source licensing, audit transitive obligations and approve
distribution of either source or images before a final tag. Retain
upstream notices during that review. This package contains no binaries,
wheelhouse, third-party image layers, target source or private state.
