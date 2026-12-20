# Configure a scanner agent

A scanner agent runs audits in Moodle containers on one Docker host. Its HTTP API calls [the shared scan service](../core/scan_service.py) directly. Use it with an API client or [connect the web UI](web-ui-agent-usage.md) to manage queues, schedules, and reports across hosts.

The agent supports container targets only. For a directory mounted from the host, use the [containerized CLI](containerized-scanner.md#scan-a-directory-mounted-from-the-host).

> **Restrict access to the agent.** It uses the host Docker socket to run commands inside target containers. Only trusted administrators should be able to submit scans. Set a unique token per agent and keep the API on a restricted network.

## Build the image

Start in the repository root on the Docker host that runs Moodle. The examples use Linux containers and the Docker socket at `/var/run/docker.sock`.

```sh
docker build -f Dockerfile.agent -t scanner-agent-image .
docker network create scanner-net
```

Create the network once per host. The web UI can use this network to reach the agent by name. The Moodle container can stay on its own network for filesystem checks.

## Start the agent

Choose one of the following examples. Both create a random token on first use, reuse it on later runs, and keep reports in `runtime/jobs`. Keep `secrets/local-agent.token` private. The [web UI guide](web-ui-agent-usage.md) uses the same file.

### Bash

```bash
(
  umask 077
  mkdir -p runtime/jobs secrets
  if [ ! -s secrets/local-agent.token ]; then
    docker run --rm --entrypoint python scanner-agent-image \
      -c "import secrets; print(secrets.token_hex(32))" > secrets/local-agent.token
  fi
)

export SCANNER_AGENT_TOKEN
SCANNER_AGENT_TOKEN="$(tr -d '\r\n' < secrets/local-agent.token)"
[[ "$SCANNER_AGENT_TOKEN" =~ [^[:space:]] ]] && docker run -d --rm \
  --name scanner-agent \
  --network scanner-net \
  -p 127.0.0.1:8001:8080 \
  -e SCANNER_AGENT_TOKEN \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD/runtime/jobs:/app/runtime/jobs" \
  -v "$PWD/config/scanner.yml:/app/config/scanner.yml:ro" \
  scanner-agent-image
```

### Windows PowerShell

Use Docker Desktop in Linux container mode. The token file uses ASCII so Windows PowerShell 5.1 does not add a UTF-16 byte order mark.

```powershell
New-Item -ItemType Directory -Force -Path runtime/jobs, secrets | Out-Null
if (-not (Test-Path -LiteralPath .\secrets\local-agent.token)) {
    $token = docker run --rm --entrypoint python scanner-agent-image -c "import secrets; print(secrets.token_hex(32))"
    if ($LASTEXITCODE -ne 0 -or -not $token) { throw "Token generation failed" }
    Set-Content -LiteralPath .\secrets\local-agent.token -Value $token -Encoding ASCII
}

$env:SCANNER_AGENT_TOKEN = ([string](Get-Content -Raw .\secrets\local-agent.token)).Trim()
if (-not $env:SCANNER_AGENT_TOKEN) { throw "The agent token is empty" }

docker run -d --rm `
  --name scanner-agent `
  --network scanner-net `
  -p 127.0.0.1:8001:8080 `
  -e SCANNER_AGENT_TOKEN `
  -v /var/run/docker.sock:/var/run/docker.sock `
  -v "$PWD/runtime/jobs:/app/runtime/jobs" `
  -v "$PWD/config/scanner.yml:/app/config/scanner.yml:ro" `
  scanner-agent-image
```

The examples [publish the agent port](https://docs.docker.com/engine/network/port-publishing/) on the host's loopback interface at `http://127.0.0.1:8001`. Containers on `scanner-net` use `http://scanner-agent:8080`. For a UI on another machine, see [Add remote agents](web-ui-agent-usage.md#add-remote-agents).

## Verify authentication

The agent reads `SCANNER_AGENT_TOKEN` on each protected request and compares it with the `X-Scanner-Agent-Token` header using `hmac.compare_digest`. **An unset or blank token disables authentication.** The agent logs a warning in that case. To change a Docker environment variable, recreate the container with the new value.

Check the service from the Docker host. In Windows PowerShell, use `curl.exe` for the health check.

```bash
curl -fsS http://127.0.0.1:8001/health
```

```json
{"status":"ok"}
```

Health checks require no token. Test authentication separately in the same shell session you used to start the agent.

**Bash**

```bash
AGENT_URL=http://127.0.0.1:8001
curl -i "$AGENT_URL/jobs/test"
curl -i -H "X-Scanner-Agent-Token: $SCANNER_AGENT_TOKEN" "$AGENT_URL/jobs/test"
```

**Windows PowerShell**

```powershell
$AgentUrl = "http://127.0.0.1:8001"
curl.exe -i "$AgentUrl/jobs/test"
curl.exe -i -H "X-Scanner-Agent-Token: $env:SCANNER_AGENT_TOKEN" "$AgentUrl/jobs/test"
```

Expect `401` for the first request and `404` for the second. The second request passes authentication, then looks up a job ID that does not exist. If both return `404`, check that the agent started with a nonempty token.

## Run a scan through the API

The remaining examples use Bash and the variables from the authentication check. Replace `moodle` and `/bitnami/moodle` with the name of a running container on this host and the absolute path to its Moodle installation.

### Submit a job

```bash
curl -fsS -X POST "$AGENT_URL/scan" \
  -H "Content-Type: application/json" \
  -H "X-Scanner-Agent-Token: $SCANNER_AGENT_TOKEN" \
  -d '{
    "container": "moodle",
    "root": "/bitnami/moodle",
    "config_path": "/app/config/scanner.yml"
  }'
```

The response includes a job ID. For example, a newly accepted job might return the following JSON.

```json
{"job_id":"0cc2617c-81e8-4e68-8cbe-c4d9cac0bb51","status":"queued"}
```

Only `container` and `root` are required. The other fields control network checks and configuration.

| Optional field | Behavior |
| --- | --- |
| `host` | Enables web exposure checks against a host reachable from the agent. Omit it to skip those checks. |
| `config_path` | Path to the YAML file inside the agent container. The image defaults to `/app/config/scanner.yml`. |
| `config_text` | YAML supplied with the request. The agent saves it as `scanner.yml` in the job directory and uses it in preference to `config_path`. |

### Check progress

Set `JOB_ID` to the ID from your own response and repeat the status request until the job reaches `finished` or `failed`.

```bash
JOB_ID=0cc2617c-81e8-4e68-8cbe-c4d9cac0bb51
curl -fsS -H "X-Scanner-Agent-Token: $SCANNER_AGENT_TOKEN" \
  "$AGENT_URL/jobs/$JOB_ID"
```

The response includes timestamps and the job status. Check `error` if the job failed. For a finished job, `report_path` and `html_path` refer to files inside the agent container.

### Download the results

```bash
mkdir -p runtime/reports
curl -fsS -H "X-Scanner-Agent-Token: $SCANNER_AGENT_TOKEN" \
  "$AGENT_URL/jobs/$JOB_ID/result" -o "runtime/reports/$JOB_ID.json"
curl -fsS -H "X-Scanner-Agent-Token: $SCANNER_AGENT_TOKEN" \
  "$AGENT_URL/jobs/$JOB_ID/report" -o "runtime/reports/$JOB_ID.html"
```

The JSON response wraps the scan data in `result` alongside `job_id` and `status`. The HTML endpoint also accepts `GET /jobs/{job_id}/report/html`.

## Troubleshooting

| HTTP status | What to check |
| --- | --- |
| `401 Unauthorized` | `Missing scanner agent token` means the request header is absent or blank. |
| `403 Forbidden` | `Invalid scanner agent token` means the supplied value differs from the agent's token. |
| `404 Not Found` | Check the job ID and the selected agent. The HTML endpoint also returns this status if the report file is missing. |
| `409 Conflict` | The job has not reached `finished`. Inspect the status and error before retrying. |

## Storage and restarts

With the bind mount shown above, the agent writes `report.json` and, when generated, `report.html` to `runtime/jobs/<job_id>/` on the host. A job that received `config_text` also has its own `scanner.yml`.

The agent keeps job status in memory. After a restart, the files remain on disk, but the API cannot look up previous job IDs. The UI can still display reports it already downloaded to `runtime/scans/<scan_id>/`.

The [web UI](web-ui-agent-usage.md) manages queues and schedules. Direct API requests bypass those queues. The agent has no persistent job database, individual user accounts, or audit log.
