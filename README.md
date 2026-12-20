# Scanner for Moodle

Scanner is an open-source Python tool for internal security audits of Moodle. It inspects files on a server or inside a Docker container, inventories plugins, and checks the installed Moodle version against a local vulnerability database.

After a migration, for example, a university IT team can check several Moodle sites for leftover backups. Scanner flags backups on disk and can verify whether the web server returns their contents. The team can prioritize exposed files and review the evidence in the HTML report.

Use the [CLI](#quick-start) for a single installation or the [web UI and agents](#managing-multiple-docker-hosts) to schedule audits across Docker hosts. Each scan also produces a [JSON report](#reading-a-report) for automation.

## What a scan covers

Scanner discovers Moodle installations under the selected directory and groups components into `core`, `additional`, and `unknown`. The [default configuration](config/scanner.yml) enables five checks.

| Check | What to look for in the report |
| --- | --- |
| Suspicious files | Backups, database dumps, temporary files, and logs left in the Moodle tree |
| File permissions | Sensitive files that other users can read or modify |
| Web exposure | Evidence that the web server serves sensitive files or raw PHP source |
| Web shell indicators | PHP files with suspicious code patterns that warrant manual review |
| Moodle core vulnerabilities | Installed core versions that fall within affected ranges in the bundled advisories |

The inventory includes third-party plugins. Vulnerability matching covers **Moodle core only**.

## Quick start

Only audit installations you own or have permission to test. The CLI works independently of the web UI and agents.

From the repository root, create a virtual environment with Python 3.12.

```sh
python -m venv .venv
```

Activate it with `source .venv/bin/activate` in Bash or `.\.venv\Scripts\Activate.ps1` in PowerShell, then install the CLI dependencies.

```sh
python -m pip install -r requirements.txt
python main.py --help
```

Scanner lists plugins through Moodle's own CLI. For a full inventory, the target environment needs PHP CLI and a working Moodle database connection.

### Moodle in a running Docker container

Run this on a machine with Docker CLI access to the container. Replace `moodle` with its name and `/bitnami/moodle` with the absolute path **inside** the container.

```sh
python main.py --container moodle --root /bitnami/moodle --output runtime/reports/scan.json
```

Omitting `--host` in container mode skips web exposure checks.

### Moodle on the local filesystem

Local mode requires `--host`. Set it to the host serving the installation at `--root`. The example assumes a local HTTP site on port 8080.

```sh
python main.py --host localhost:8080 --root /var/www/moodle --output runtime/reports/scan.json
```

Web exposure checks send HTTP requests by default. For HTTPS, set `analyzers.web_exposure.schemes` to `[https]` in [scanner.yml](config/scanner.yml). Use `--config` to supply a separate configuration file.

## Reading a report

Open `runtime/reports/scan.html` to review the results. In `scan.json`, look under `cms_data.moodle` for the inventory, `findings_summary` for counts, and `findings` for the evidence behind each check.

This excerpt comes from a local test with a synthetic Moodle directory and only the permissions check enabled.

```json
{
  "findings_summary": {
    "count_total": 3,
    "by_severity": { "high": 1, "medium": 2 },
    "by_rule": { "world_writable": 1, "group_writable": 1, "world_readable": 1 }
  }
}
```

All three findings refer to **one file**, `config.php` with mode `0666`. Write access for everyone triggered the high-severity finding. Group write access and read access for everyone triggered the two medium-severity findings.

## Managing multiple Docker hosts

The web UI queues manual and scheduled scans separately for each agent. Each agent inspects containers on its own host. The UI retrieves the reports and keeps a local scan history without needing direct access to the hosts' Docker sockets.

```mermaid
flowchart LR
    UI["Web UI and scheduler"] --> QA["Queue A"] --> A["Agent on host A"] --> MA["Moodle containers on A"]
    UI --> QB["Queue B"] --> B["Agent on host B"] --> MB["Moodle containers on B"]
```

Register each agent in `config/agents.yml` with a URL reachable from the web UI. Use `token_env` or `token_file` to supply its token. See the [example registry](config/agents.example.yml) for the available fields.

## Deployment guides

| Guide | When to use it |
| --- | --- |
| [Run Scanner in a container](docs/containerized-scanner.md) | Run a one-off audit of a Moodle container or a mounted directory. |
| [Configure a scanner agent](docs/scanner-agent.md) | Set up token authentication, submit a job through the API, and download reports. |
| [Connect the web UI to multiple agents](docs/web-ui-agent-usage.md) | Start with one host, add remote agents, and schedule recurring audits. |

## Security and limitations

- **An agent without `SCANNER_AGENT_TOKEN` allows unauthenticated scans.** Set a strong token on each agent, restrict the UI and APIs to a trusted network, and protect traffic between them.
- Docker socket access is highly privileged. Restrict access to the agents and their configuration.
- Reports can contain sensitive paths, source excerpts, and infrastructure details. Keep reports and credentials out of version control.
- Review findings manually. Heuristic checks can produce false positives, and a clean report does not rule out vulnerabilities.
- The bundled NVD snapshot was generated on **6 April 2026**. It does not update automatically. Verify version matches against current Moodle advisories.

## Contributing

Useful contributions include reproducible false-positive reports, tests for Moodle version matching, and corrections to deployment examples. For a bug report, include the Moodle version, scan mode, expected behavior, and a minimal sanitized example.

To add a check, start with the [analyzer interface](analyzers/base.py) and [Moodle rules](analyzers/cms/moodle/). Enable the analyzer in [scanner.yml](config/scanner.yml).

## License and data sources

The original Scanner source code is licensed under the [Apache License, Version 2.0](LICENSE). Third-party components and the bundled vulnerability data retain their own terms. See the [third-party notices](THIRD_PARTY_NOTICES.md), [data provenance](storage/vulns/data/moodle/README.md), and [CVE Terms of Use](storage/vulns/data/moodle/LICENSE-CVE.txt).

The vulnerability data comes from the NIST National Vulnerability Database (NVD). This product uses data from the NVD API but is not endorsed or certified by the NVD.
