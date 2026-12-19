# Scanner

A Python service for internal, white-box security auditing of CMS and LMS installations. Currently supports Moodle.

## Features

- CMS discovery and component inventory
- Suspicious file, file permission, web exposure and potential web shell checks
- Moodle core vulnerability matching against a bundled NVD-derived snapshot
- Local and Docker-container scanning, JSON and HTML reports
- Central web interface, remote scanner agents, queues and scheduled scans

## Quick start

Use Python 3.12 and run from the repository root:

```sh
python -m venv .venv
# Activate the virtual environment for your operating system.
python -m pip install -r requirements.txt
python main.py --help
python main.py --root /path/to/moodle --output runtime/reports/scan.json
```

For Docker and distributed operation, see the existing documentation (currently in Russian):

- [Containerized scanner](docs/containerized-scanner.md)
- [Scanner agent](docs/scanner-agent.md)
- [Web UI and multiple agents](docs/web-ui-agent-usage.md)

The default analyzer configuration is `config/scanner.yml`. For multiple agents, copy `config/agents.example.yml` to `config/agents.yml` and configure your own endpoints and token sources. Do not commit working credentials or scan reports.

## Security and limitations

Only scan systems you own or are authorized to audit. This is an internal tool, not a hardened public-facing service. Keep the web UI and agent APIs on a trusted, restricted network; configure a strong agent token and protected transport. An agent without a configured token permits unauthenticated access. Docker socket access is highly privileged. Reports may contain sensitive infrastructure information. Findings require review and do not guarantee comprehensive vulnerability detection.

The bundled vulnerability data is a snapshot, not a live feed. Data source: NIST National Vulnerability Database (NVD). This product uses data from the NVD API but is not endorsed or certified by the NVD.

## License

The original Scanner source code is licensed under the [Apache License, Version 2.0](LICENSE). Third-party components and data remain subject to their respective terms.

See [third-party notices](THIRD_PARTY_NOTICES.md) and [vulnerability data terms](storage/vulns/data/moodle/README.md). The bundled data is not licensed under Apache-2.0.
