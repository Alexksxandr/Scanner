# Containerized scanner

Этот образ упаковывает CLI-сканер в отдельный контейнер. Target mode при этом не меняется:

- `local` означает, что сканируется файловая система внутри scanner-container или каталог, примонтированный в него как volume.
- `container` означает, что сканируется другой целевой контейнер через Docker CLI и Docker socket хоста.

Если нужен центральный web UI для запуска scan на нескольких `scanner-agent` серверах, смотри [docs/web-ui-agent-usage.md](web-ui-agent-usage.md).

## Известные ограничения

- scanner-container использует Docker socket хоста.
- Для `web_exposure` нужно указывать web host, доступный из scanner-container.
- Container mode требует корректных `--container` и `--root`.

## Build

```bash
docker build -t scanner-image .
```

## Проверка Docker CLI внутри scanner-container

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --entrypoint docker \
  scanner-image ps
```

Проверка доступа к Moodle-контейнеру:

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  --entrypoint docker \
  scanner-image exec moodle php -v
```

## Container mode

`--root` в этом режиме является путём внутри целевого Moodle-контейнера.

```bash
mkdir -p runtime/reports

docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd)/runtime:/app/runtime" \
  scanner-image \
  --container moodle \
  --root /bitnami/moodle \
  --output /app/runtime/reports/report.json
```

JSON-отчёт появится как `runtime/reports/report.json`, HTML-отчёт как `runtime/reports/report.html`.

Если нужен `WebExposureAnalyzer`, передайте явный web host:

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd)/runtime:/app/runtime" \
  scanner-image \
  --container moodle \
  --root /bitnami/moodle \
  --host localhost:8080 \
  --output /app/runtime/reports/report.json
```

Если --host не передан, основной scan всё равно выполняется, но `WebExposureAnalyzer` пропускается.

## Внешний config

Можно использовать config из image по умолчанию или примонтировать свой файл и передать `--config`:

```bash
docker run --rm \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd)/runtime:/app/runtime" \
  -v "$(pwd)/config/scanner.yml:/app/config/scanner.yml:ro" \
  scanner-image \
  --container moodle \
  --root /bitnami/moodle \
  --config /app/config/scanner.yml \
  --output /app/runtime/reports/report.json
```

## Local mode из контейнера

Для local mode target-каталог нужно примонтировать внутрь scanner-container:

```bash
docker run --rm \
  -v "$(pwd)/runtime:/app/runtime" \
  -v /srv/moodle:/target/moodle:ro \
  scanner-image \
  --host http://localhost:8080 \
  --root /target/moodle \
  --output /app/runtime/reports/local-report.json
```

`local` означает, что сканируется файловая система внутри scanner-container или каталог, примонтированный в него как volume.
