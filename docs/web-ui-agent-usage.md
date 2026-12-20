# Connect the web UI to multiple agents

Use one web UI to launch audits, schedule recurring scans, and review reports from multiple Docker hosts. Each host runs its own [scanner agent](scanner-agent.md) next to its Moodle containers. Only the agents need access to the Docker socket.

```text
Web UI
  |-- Agent A on host A
  |     |-- Moodle container 1
  |     +-- Moodle container 2
  +-- Agent B on host B
        +-- Moodle container 3
```

Start with one agent on the same host as the UI. Once you can open a report, [add remote agents](#add-remote-agents).

> **Keep the UI private.** Anyone with access to its administrative pages can change the configuration and request scans. The UI has no built-in user or role management. Restrict access to administrators and use authenticated, encrypted connections across hosts.

## Start with one Docker host

### 1. Prepare the agent

Follow [Configure a scanner agent](scanner-agent.md) through the authentication check. The examples below assume that the agent is running as `scanner-agent` on the `scanner-net` network and that you have its token in `secrets/local-agent.token`.

Use the following addresses for this setup.

| Client | Destination | Address |
| --- | --- | --- |
| Browser on the Docker host | Web UI | `http://127.0.0.1:8000` |
| Terminal on the Docker host | Agent API | `http://127.0.0.1:8001` |
| Web UI container | Agent API | `http://scanner-agent:8080` |

Inside the UI container, `localhost` refers to the UI container itself. The [Docker bridge network](https://docs.docker.com/engine/network/drivers/bridge/) lets the UI resolve the agent by container name.

### 2. Register the agent

From the repository root, create `config/agents.yml` with the following contents. If you already have a registry, add the entry to its existing `agents` list.

```yaml
agents:
  - id: local
    name: Local Agent
    base_url: http://scanner-agent:8080
    token_file: /app/secrets/local-agent.token
```

The `token_file` path points to a file inside the UI container. The next step mounts the host's `secrets` directory at `/app/secrets`. Keep the token value out of the YAML file.

### 3. Build and start the UI

Build the image from the repository root.

```sh
docker build -f Dockerfile.web -t scanner-web-ui-image .
```

Use either Bash or PowerShell. The UI needs write access to its configuration directory for the built-in editors. It only needs read access to the token files.

**Bash**

```bash
mkdir -p runtime/scans runtime/schedules
docker run -d --rm \
  --name scanner-web-ui \
  --network scanner-net \
  -p 127.0.0.1:8000:8000 \
  -v "$PWD/runtime/scans:/app/runtime/scans" \
  -v "$PWD/runtime/schedules:/app/runtime/schedules" \
  -v "$PWD/config:/app/config" \
  -v "$PWD/secrets:/app/secrets:ro" \
  scanner-web-ui-image
```

**Windows PowerShell**

```powershell
New-Item -ItemType Directory -Force -Path runtime/scans, runtime/schedules | Out-Null
docker run -d --rm `
  --name scanner-web-ui `
  --network scanner-net `
  -p 127.0.0.1:8000:8000 `
  -v "$PWD/runtime/scans:/app/runtime/scans" `
  -v "$PWD/runtime/schedules:/app/runtime/schedules" `
  -v "$PWD/config:/app/config" `
  -v "$PWD/secrets:/app/secrets:ro" `
  scanner-web-ui-image
```

Open `http://127.0.0.1:8000/agents` and select **Check agents**. A successful health check confirms that the agent responds. The first scan also tests the token and the agent's access to Moodle.

### 4. Run a scan

Open `http://127.0.0.1:8000/scans/new`. Adjust the container name and root for your installation.

| Field | Example | Meaning |
| --- | --- | --- |
| Server / Agent | `Local Agent` | The agent on the host running Moodle |
| Container | `moodle` | A running container on that host |
| Root | `/bitnami/moodle` | Absolute path inside the Moodle container |
| Web host | Leave blank for the first run | Optional address reachable from the agent for web exposure checks |
| Config path | `/app/config/scanner.yml` | Fallback configuration path when the agent receives no YAML snapshot |
| Label | `After migration` | Optional description for the scan history |

Select **Start scan**. Open the scan in `/scans` and check that the selected agent and target are correct. After it finishes, open the HTML report and download the JSON result.

## Add remote agents

1. [Start an agent](scanner-agent.md#start-the-agent) on each additional Moodle host. Use a different token per host.
2. Make each API reachable from the UI container over a protected connection. The example agent publishes port `8001` on the host's loopback interface. A reverse proxy on that host can forward an internal HTTPS address to `http://127.0.0.1:8001`. Restrict access to the UI host.
3. Provision each agent's matching token on the UI host. The example below reads one token from `secrets/server-1.token` and another from an environment variable inside the UI container.
4. Add the new entries to `config/agents.yml`. Replace the example DNS names with addresses that the UI container can reach.

```yaml
agents:
  - id: local
    name: Local Agent
    base_url: http://scanner-agent:8080
    token_file: /app/secrets/local-agent.token

  - id: server-1
    name: Moodle Server 1
    base_url: https://agent-1.example.org
    token_file: /app/secrets/server-1.token

  - id: server-2
    name: Moodle Server 2
    base_url: https://agent-2.example.org
    token_env: SCANNER_AGENT_SERVER_2_TOKEN
```

For `server-2`, set `SCANNER_AGENT_SERVER_2_TOKEN` in the host shell and include `-e SCANNER_AGENT_SERVER_2_TOKEN` before the image name when creating the UI container. Alternatively, use a separate `token_file` for that agent.

Each `id` must be unique. The UI accepts HTTP and HTTPS URLs and trims trailing slashes. Saving through `/config/agents` reloads the registry immediately. If you edit the file outside the UI, restart the UI to reload it. Recreate the container when changing Docker environment variables.

### How the UI selects a token

The UI resolves the token before each API request, using the first configured source in this order.

1. `token_env` names an environment variable in the UI process.
2. `token_file` points to a readable, nonempty UTF-8 file in the UI container.
3. `token` supplies an inline value for local development only. Avoid placing real credentials in this field.

An invalid source stops the request. The UI will not fall back to a lower-priority source if a configured environment variable is empty or a file is missing. When rotating a token, update both the agent and the UI's token source. The UI rereads mounted token files without a restart.

If `config/agents.yml` is missing, the UI creates one agent with ID `default` and no token. It uses `SCANNER_AGENT_BASE_URL` or, if unset, `http://localhost:8001`. For the authenticated Docker setup above, keep the registry file mounted.

## Manage queues and schedules

The UI keeps a separate queue for each agent. When an agent is busy, additional requests for it wait in order. Other agents can continue working. Open `/agents` to see the current request and queue length for each host.

To schedule a daily scan, open `/schedules`, choose a half-hour slot in **UTC**, and enter one container name per line under the appropriate agent. Select **Save**. Use **Clear slot** to remove all entries for that time.

Scheduled scans use `/bitnami/moodle` as the root and leave the web host empty. Use the manual form for a different root or for web exposure checks. The scheduler runs in the UI process. Set `SCANNER_ENABLE_SCHEDULE_RUNNER=0` to disable it.

## Edit scanner settings

| Page | Purpose | Default location | Environment variable |
| --- | --- | --- | --- |
| `/config/agents` | Agent registry | `config/agents.yml` | `SCANNER_AGENTS_CONFIG_PATH` |
| `/config/scanner` | Global scanner settings | `config/scanner.yml` | `SCANNER_CONFIG_PATH` |
| `/config/scanner` | Per-agent settings | `config/scanner.d/<agent_id>.yml` | `SCANNER_CONFIG_OVERRIDES_DIR` |

On `/config/scanner`, use **Config target** to select **Global default** or an agent. A new agent override starts with the global settings. Saving creates a separate configuration for that agent. **Use global** backs up and removes the override.

Both editors validate the YAML mapping before saving. Before overwriting an existing file, the editor creates a copy in a `backups` directory beside it. If validation or backup fails, the existing file stays in place.

When the UI dispatches a job, it reads the agent override if present, otherwise the global configuration. It sends that YAML as `config_text` with `POST /scan`. The agent saves a snapshot in its job directory and uses it for that run. Editing the UI configuration leaves running jobs unchanged.

## Find reports and logs

The UI assigns a `scan_id` to each request. The selected agent returns a separate `job_id`. The UI records the agent ID, name, base URL, and job ID in `meta.json` and polls the same agent for updates. The token value stays out of the scan metadata.

| Location | Contents |
| --- | --- |
| `/` and `/scans` | Dashboard and scan history |
| `/scans/<scan_id>` | Target, status, findings, and report links |
| `/scans/<scan_id>/report` | HTML report |
| `/scans/<scan_id>/json` | Downloadable JSON result |
| UI host, `runtime/scans/<scan_id>/` | `meta.json`, `stdout.log`, `stderr.log`, and downloaded `result.json` and `result.html` |
| Agent host, `runtime/jobs/<job_id>/` | `scanner.yml` for UI jobs with a configuration snapshot, `report.json`, and `report.html` when available |

The UI retains downloaded reports even if the agent restarts. Treat logs and reports as sensitive and keep them out of version control.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Health check fails | Confirm the agent is running. Check the URL from the UI container's network. On a single host, both containers must join `scanner-net`. |
| A token source is missing | Check the variable inside the UI container or verify the file mount and permissions. Avoid printing the token. |
| Health succeeds but a scan returns `401` or `403` | [Verify authentication](scanner-agent.md#verify-authentication). A missing header returns `401` and an incorrect token returns `403`. |
| A scan stays queued | Check the current request for that agent on `/agents`. |
| The job fails | Check the selected host, container name, and installation path. Compare the UI logs with the agent's job directory. |
| The agent cannot find a previous job | A restart clears the agent's in-memory job records. Check for a downloaded report in the UI or a saved report on the agent host. |

To verify the target, run these commands on the selected agent's Docker host. Substitute your own container name and Moodle path.

```bash
docker ps
docker exec moodle test -d /bitnami/moodle
docker exec moodle php -v
```

The directory check exits successfully without output when the path exists. For direct API requests and response formats, see the [scanner agent guide](scanner-agent.md#run-a-scan-through-the-api).
