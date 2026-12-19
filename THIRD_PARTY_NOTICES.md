# Third-party notices

Scanner's original source code is licensed under Apache-2.0. Third-party dependencies and data retain their own terms.

## Python dependencies

The following direct dependencies are installed separately using pip; they are not bundled as library source code in this repository. License identifiers below reflect the reported audit metadata (19 December 2026); consult each package's actual license for the version installed.

| Package | Reported license | Upstream |
| --- | --- | --- |
| PyYAML | MIT | https://pyyaml.org/ |
| FastAPI | MIT | https://github.com/fastapi/fastapi |
| Uvicorn | BSD-3-Clause | https://github.com/encode/uvicorn |
| Jinja2 | BSD (variant not specified by audit) | https://github.com/pallets/jinja |
| HTTPX | BSD-3-Clause | https://github.com/encode/httpx |

Transitive dependencies are resolved at installation time. The audited environment also included MIT, BSD-3-Clause, Apache-2.0, PSF-2.0 and MPL-2.0 (certifi) packages. This list is not a complete redistribution notice for a built image or bundled environment.

## Vulnerability data

The bundled Moodle snapshot is derived from NVD. See [data provenance and notices](storage/vulns/data/moodle/README.md) and [CVE license](storage/vulns/data/moodle/LICENSE-CVE.txt).

## Container dependencies

Dockerfiles reference upstream base images and install system packages. Their licenses remain applicable. Distributors of built images must separately review and satisfy the terms of all included components.
