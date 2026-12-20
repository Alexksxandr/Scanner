# Run Scanner in a container

Use the Scanner image for a one-off audit without installing the Python CLI on the host. For recurring scans across servers, see [Connect the web UI to multiple agents](web-ui-agent-usage.md).

The scan mode determines where Scanner looks for Moodle.

| Mode | What Scanner reads | Example `--root` | Docker socket |
| --- | --- | --- | --- |
| Container | Files inside a running Moodle container | `/bitnami/moodle` | Required |
| Local | Files visible inside the Scanner container, including bind mounts | `/target/moodle` | Unnecessary |

Only audit systems you own or have permission to test. Mounting the Docker socket gives the Scanner container [extensive control over the host](https://docs.docker.com/engine/security/). Use a trusted image and mount the socket only for container mode.

## Build the image

Run the Bash examples from the repository root on a Docker host using Linux containers. They assume the Docker socket is at `/var/run/docker.sock`.

```bash
docker build -t scanner-image .
mkdir -p runtime/reports
docker run --rm scanner-image --help
```

## Scan a running Moodle container

The examples use a container named `moodle`. Replace the name and the absolute path to the Moodle installation with the values for your deployment.

First, check that the Docker CLI inside the Scanner image can list containers and run PHP in the target.

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --entrypoint docker scanner-image ps

docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --entrypoint docker scanner-image exec moodle php -v
```

Run the scan. The `--root` path belongs to the Moodle container. The `--output` path belongs to the Scanner container.

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD/runtime:/app/runtime" \
  scanner-image \
  --container moodle \
  --root /bitnami/moodle \
  --output /app/runtime/reports/report.json
```

Open `runtime/reports/report.html` on the host to review the findings. Use `runtime/reports/report.json` for automation. The bind mount keeps both files after Docker removes the Scanner container. Choose a different output name to keep earlier reports.

### Include web exposure checks

In container mode, omitting `--host` skips web exposure checks. To enable them, supply a web address reachable **from the Scanner container**. The next example assumes Moodle is already on a Docker network named `moodle-net` and serves HTTP at `moodle:8080` on that network.

```bash
docker run --rm \
  --network moodle-net \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD/runtime:/app/runtime" \
  scanner-image \
  --container moodle \
  --root /bitnami/moodle \
  --host moodle:8080 \
  --output /app/runtime/reports/web-report.json
```

Use the port Moodle listens on inside the network. Here, `localhost` would refer to Scanner itself. The default configuration uses HTTP. For HTTPS, set `analyzers.web_exposure.schemes` to `[https]` in the configuration file.

### Supply an external configuration

The image includes [config/scanner.yml](../config/scanner.yml). To use the current file from your checkout without rebuilding, mount it read-only and pass its path inside the Scanner container.

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD/runtime:/app/runtime" \
  -v "$PWD/config/scanner.yml:/app/config/scanner.yml:ro" \
  scanner-image \
  --container moodle \
  --root /bitnami/moodle \
  --config /app/config/scanner.yml \
  --output /app/runtime/reports/custom-report.json
```

## Scan a directory mounted from the host

Use local mode when the Moodle files are available on the host. This example mounts `/srv/moodle` read-only and assumes the same site is reachable at `moodle:8080` on `moodle-net`. Local mode requires `--host`.

```bash
docker run --rm \
  --network moodle-net \
  -v "$PWD/runtime:/app/runtime" \
  -v /srv/moodle:/target/moodle:ro \
  scanner-image \
  --host moodle:8080 \
  --root /target/moodle \
  --output /app/runtime/reports/local-report.json
```

The [Scanner image](../Dockerfile) does not include PHP CLI. File checks can run on the mounted directory, but a full plugin inventory requires PHP and access to the Moodle database. Use [container mode](#scan-a-running-moodle-container) to run Moodle's CLI in its own environment.

For help interpreting the reports, see [Reading a report](../README.md#reading-a-report).
