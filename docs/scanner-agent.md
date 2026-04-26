# Scanner agent MVP

`scanner-agent` - отдельный HTTP-сервис поверх scanner core. Он не запускает `python main.py` через subprocess, а вызывает общий Python entrypoint `core.scan_service.run_scan()`.

MVP поддерживает container mode.

Полный сценарий запуска вместе с web UI, multi-server режимом и token-auth описан в [docs/web-ui-agent-usage.md](web-ui-agent-usage.md).

В multi-server схеме каждый сервер с Moodle запускает свой `scanner-agent`. Центральный `web UI` хранит список agents в `config/agents.yml`, выбирает нужный agent перед запуском scan и обращается к API этого agent по `base_url`.

> Do not expose scanner-agent API to the public internet without authentication, VPN/firewall restrictions, or reverse proxy access control.

## Build

```bash
docker build -f Dockerfile.agent -t scanner-agent-image .
```

## Run

```bash
mkdir -p runtime/jobs

docker run --rm \
  -p 8001:8080 \
  -e SCANNER_AGENT_TOKEN="change-me-long-random-token" \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd)/runtime:/app/runtime" \
  -v "$(pwd)/config/scanner.yml:/app/config/scanner.yml:ro" \
  scanner-agent-image
```

Agent использует Docker CLI внутри контейнера и Docker socket хоста, чтобы выполнять `docker exec` в целевой Moodle-контейнер.

Если agent находится на отдельном сервере, порт `8080` внутри контейнера нужно опубликовать на доступный для `web UI` адрес, например `http://192.0.2.50:8001`.

## API-token

Ожидаемый token задается переменной окружения:

```text
SCANNER_AGENT_TOKEN
```

Защищенные запросы должны передавать HTTP-заголовок:

```text
X-Scanner-Agent-Token: <token>
```

Если `SCANNER_AGENT_TOKEN` не задан, agent работает без token-auth и пишет warning:

```text
SCANNER_AGENT_TOKEN is not configured; scanner-agent API is running without authentication
```

Этот режим нужен только для локальной разработки.

`scanner-agent` проверяет ожидаемый token при каждом защищенном запросе. Если значение `SCANNER_AGENT_TOKEN` меняется в окружении процесса, следующий запрос будет проверяться уже против нового значения. В обычном Docker-сценарии env контейнера меняется через перезапуск контейнера.

## API

`GET /health` открыт без token и не возвращает чувствительную информацию:

```bash
curl http://localhost:8001/health
```

Ожидаемый ответ:

```json
{"status":"ok"}
```

Создать scan job:

```bash
curl -X POST http://localhost:8001/scan \
  -H "Content-Type: application/json" \
  -H "X-Scanner-Agent-Token: change-me-long-random-token" \
  -d '{
    "container": "moodle",
    "root": "/bitnami/moodle",
    "host": "http://host.docker.internal:8080",
    "config_path": "/app/config/scanner.yml"
  }'
```

Проверить статус:

```bash
curl -H "X-Scanner-Agent-Token: change-me-long-random-token" \
  http://localhost:8001/jobs/<job_id>
```

В статусе job доступны пути к локальным артефактам agent:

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
curl -H "X-Scanner-Agent-Token: change-me-long-random-token" \
  http://localhost:8001/jobs/<job_id>/result
```

Получить HTML-отчет:

```bash
curl -H "X-Scanner-Agent-Token: change-me-long-random-token" \
  http://localhost:8001/jobs/<job_id>/report
```

Также доступен alias:

```text
GET /jobs/<job_id>/report/html
```

Если job еще не завершена, result/report endpoint вернет `409` со статусом job. Если HTML-файл отсутствует, report endpoint вернет `404`.

## Auth errors

Если `SCANNER_AGENT_TOKEN` задан, но запрос пришел без заголовка:

```http
401 Unauthorized
```

```json
{"detail":"Missing scanner agent token"}
```

Если token неверный:

```http
403 Forbidden
```

```json
{"detail":"Invalid scanner agent token"}
```

Сравнение token выполняется через `hmac.compare_digest`.

## Результаты

JSON-отчет сохраняется в:

```text
runtime/jobs/<job_id>/report.json
```

HTML-отчет сохраняется рядом:

```text
runtime/jobs/<job_id>/report.html
```

После рестарта agent-container in-memory статусы jobs теряются. Файловые отчеты остаются в примонтированном `runtime` volume.

Если центральный `web UI` уже успел скачать `result.json` и `report.html`, локальный snapshot scan останется доступен в `runtime/scans/<scan_id>/` даже после рестарта agent. Если job еще не была завершена и agent потерял in-memory job store, `web UI` покажет ошибку, что agent job не найден.

## Ограничения MVP

- Поддерживается container mode.
- Нужны корректные `container` и `root` внутри целевого контейнера.
- Для `web_exposure` нужен `host`, доступный из scanner-agent container.
- Agent использует Docker socket хоста.
- Agent хранит статусы jobs in-memory.
- Нет БД, очереди, пользовательской auth, scheduler и audit log.
- Оркестрация нескольких серверов находится на стороне `web UI`: agent сам не знает про другие agents.
