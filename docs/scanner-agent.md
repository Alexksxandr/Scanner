# Scanner agent MVP

Scanner-agent - это отдельный HTTP-сервис поверх существующего scanner core. Он не запускает `python main.py` через subprocess, а вызывает общий Python entrypoint `core.scan_service.run_scan()`.

MVP поддерживает только container mode.

Полный сценарий запуска вместе с текущим web UI описан в [docs/web-ui-agent-usage.md](web-ui-agent-usage.md).

## Build

```bash
docker build -f Dockerfile.agent -t scanner-agent-image .
```

## Run

```bash
mkdir -p runtime/jobs

docker run --rm \
  -p 8081:8080 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd)/runtime:/app/runtime" \
  -v "$(pwd)/config/scanner.yml:/app/config/scanner.yml:ro" \
  scanner-agent-image
```

Agent использует Docker CLI внутри контейнера и Docker socket хоста, чтобы выполнять `docker exec` в целевой Moodle-контейнер.

## API

Healthcheck:

```bash
curl http://localhost:8081/health
```

Создать scan job:

```bash
curl -X POST http://localhost:8081/scan \
  -H "Content-Type: application/json" \
  -d '{
    "container": "moodle",
    "root": "/bitnami/moodle",
    "host": "http://host.docker.internal:8080",
    "config_path": "/app/config/scanner.yml"
  }'
```

Проверить статус:

```bash
curl http://localhost:8081/jobs/<job_id>
```

В статусе job теперь доступны и пути к локальным артефактам agent:

```json
{
  "job_id": "...",
  "status": "finished",
  "report_path": "/app/runtime/jobs/<job_id>/report.json",
  "html_path": "/app/runtime/jobs/<job_id>/report.html"
}
```

Получить результат:

```bash
curl http://localhost:8081/jobs/<job_id>/result
```

Получить HTML-отчёт:

```bash
curl http://localhost:8081/jobs/<job_id>/report
```

Если job ещё не завершена, endpoint результата вернёт `409` со статусом job.
Для HTML-отчёта логика такая же: незавершённая job вернёт `409`, отсутствующий HTML-файл вернёт `404`.

## Результаты

JSON-отчёт сохраняется в:

```text
runtime/jobs/<job_id>/report.json
```

HTML-отчёт сохраняется рядом:

```text
runtime/jobs/<job_id>/report.html
```

После рестарта agent-container in-memory статусы jobs теряются. Файловые отчёты остаются в примонтированном `runtime` volume.

## Ограничения MVP

- Поддерживается только container mode.
- Нужны корректные `container` и `root` внутри целевого контейнера.
- Для `web_exposure` нужен `host`, доступный из scanner-agent container.
- Agent использует Docker socket хоста.
- Нет БД, очереди, auth, scheduler и orchestration нескольких серверов.
