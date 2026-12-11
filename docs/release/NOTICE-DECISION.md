# License and NOTICE decision sheet

Project license and redistribution approval are open owner decisions.
The candidate package contains reviewed source and descriptive metadata.
Do not infer permission to license the project from a public repository.
Record contributor rights and third-party terms before selecting a
license or creating the final NOTICE.

| Material | Review before distribution |
| --- | --- |
| Penguin engine and separately authored frontend/course contributions | Obtain source ownership or contributor permission and retain attribution. Review returned source ZIP and package manifests when available. |
| Docker base and apt dependencies | Use the exact inspected image digest and its CycloneDX inventory. Review architecture-specific layers, missing license metadata and applicable notices before sharing an image. |
| Python runtime and worker dependencies | Compare the SHA-256-bound wheel lock, tested interpreter and worker inventory. Review license expressions and classifiers as declared metadata. Verify packages with unknown or ambiguous terms from the exact distributions. |
| Optional analyzers and course tooling | Resolve the exact Semgrep distribution, CodeQL usage terms, SpotBugs and FindSecBugs license/notice obligations, plus each independently supplied adapter. Their binaries are outside the source bundle. |
| Instructor and benchmark materials | Review each benchmark data license and preserve notices where redistribution is permitted. Keep the course catalogue, private labels, raw receipts and assessment data outside the bundle. |

Prepare the final NOTICE from verified distribution contents after
rights review, including actual upstream credits. The SBOM and worker
inventory support that review. They are not license grants. See the
[dependency and redistribution inventory](DEPENDENCIES.md).
