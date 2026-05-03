# Web UI + scanner-agent multi-server

Этот файл описывает сценарий, в котором один центральный `web UI` управляет одним или несколькими `scanner-agent` серверами.

```text
central web UI
  |-- scanner-agent server-1
  |     `-- Moodle containers on server-1
  |-- scanner-agent server-2
  |     `-- Moodle containers on server-2
  `-- scanner-agent server-3
        `-- Moodle containers on server-3
```

`web UI` сам не сканирует файловую систему и не требует Docker socket. Он отправляет job выбранному `scanner-agent`, передает `X-Scanner-Agent-Token`, poll'ит статус именно у этого agent, забирает JSON/HTML результат и хранит локальный snapshot в `runtime/scans/<scan_id>/`.

> Do not expose scanner-agent API to the public internet without authentication, VPN/firewall restrictions, or reverse proxy access control.

## Что запускается

1. Один центральный `web UI`.
2. Один или несколько `scanner-agent` сервисов.
3. На каждом целевом сервере с Moodle: свой `scanner-agent`, доступ к Docker socket этого сервера, свой `config/scanner.yml`, свой `runtime/jobs`.

Для single-agent разработки можно не создавать `config/agents.yml`: если файла нет, `web UI` использует fallback из `SCANNER_AGENT_BASE_URL`.

## Требования

- Docker должен быть доступен на каждом сервере, где работает `scanner-agent`.
- Целевой Moodle должен работать в контейнере на том же сервере, где запущен соответствующий `scanner-agent`.
- Для `scanner-agent` нужен Docker socket хоста.
- Для `web UI` нужен список agents в `config/agents.yml` или один fallback agent через `SCANNER_AGENT_BASE_URL`.
- `base_url` каждого agent должен быть доступен с центральной машины, где работает `web UI`.
- Для production у каждого `scanner-agent` должен быть задан `SCANNER_AGENT_TOKEN`.

## API-token

`scanner-agent` защищает scan/job endpoints статическим token-ом. Token задается на стороне agent:

```bash
docker run --rm \
  --name scanner-agent \
  -p 8001:8080 \
  -e SCANNER_AGENT_TOKEN="change-me-long-random-token" \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd)/runtime:/app/runtime" \
  -v "$(pwd)/config/scanner.yml:/app/config/scanner.yml:ro" \
  scanner-agent-image
```

Если `SCANNER_AGENT_TOKEN` не задан, agent работает без auth и пишет warning в лог. Это удобно для локальной разработки, но не подходит для открытых стендов.

`GET /health` остается открытым и возвращает только:

```json
{"status":"ok"}
```

Защищенные endpoints требуют заголовок:

```text
X-Scanner-Agent-Token: <token>
```

Защищены:

- `POST /scan`;
- `GET /jobs/{job_id}`;
- `GET /jobs/{job_id}/result`;
- `GET /jobs/{job_id}/report`;
- `GET /jobs/{job_id}/report/html`.

Если token отсутствует, agent вернет `401` с `Missing scanner agent token`. Если token неверный, agent вернет `403` с `Invalid scanner agent token`.

## Конфигурация agents

Рекомендуемый файл:

```text
config/agents.yml
```

В `agents.yml` не нужно хранить реальные tokens. Нужно хранить способ получить token:

```yaml
agents:
  - id: local
    name: Local Agent
    base_url: http://localhost:8001
    token_env: SCANNER_AGENT_LOCAL_TOKEN

  - id: server-1
    name: Moodle Server 1
    base_url: http://192.0.2.11:8001
    token_file: /app/secrets/server-1.token

  - id: dev-only
    name: Dev inline-token agent
    base_url: http://localhost:8002
    token: change-me-dev-only
```

Правила:

- `id` должен быть уникальным.
- `base_url` должен быть валидным `http://` или `https://` URL.
- trailing slash в `base_url` нормализуется автоматически.
- `token_env` имеет приоритет над `token_file`.
- `token_file` имеет приоритет над inline `token`.
- `token` допускается только для локального dev/test.
- Не хранить реальные agent tokens в `agents.yml`; для реального использования применять `token_env` или `token_file`.

Если `token_env` указан, но переменной окружения нет, `web UI` не запустит scan на этом agent и покажет:

```text
Token env variable SCANNER_AGENT_SERVER_1_TOKEN is not set for agent server-1
```

Если `token_file` отсутствует, не читается или пустой, `web UI` тоже не запустит scan на этом agent и покажет понятную ошибку. Значение token не выводится в UI, logs, `meta.json` или JSON snapshots.

`web UI` перечитывает `token_env` или `token_file` при каждом запросе к agent API. Если содержимое уже примонтированного token-файла изменилось, новые запросы будут использовать новое значение без перезапуска `web UI`. Если изменился сам список agents в `config/agents.yml`, для появления нового agent в dropdown всё ещё нужен перезапуск `web UI`.

Если `config/agents.yml` отсутствует, создается fallback agent:

- `id = default`;
- `name = Default scanner-agent`;
- `base_url = SCANNER_AGENT_BASE_URL` или `http://localhost:8001`;
- token не задается.

## Шаг 1. Собрать images

```bash
docker build -f Dockerfile.agent -t scanner-agent-image .
docker build -f Dockerfile.web -t scanner-web-ui-image .
```

## Шаг 2. Запустить scanner-agent

На каждом сервере с Moodle запусти свой agent. Пример:

```bash
mkdir -p runtime/jobs runtime/scans

docker run --rm \
  --name scanner-agent \
  -p 8001:8080 \
  -e SCANNER_AGENT_TOKEN="test-secret" \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd)/runtime:/app/runtime" \
  -v "$(pwd)/config/scanner.yml:/app/config/scanner.yml:ro" \
  scanner-agent-image
```

```powershell
mkdir -p runtime/jobs runtime/scans

docker run --rm `
  --name scanner-agent `
  -p 8001:8080 `
  -e SCANNER_AGENT_TOKEN="test-secret" `
  -v /var/run/docker.sock:/var/run/docker.sock `
  -v "$(pwd)/runtime:/app/runtime" `
  -v "$(pwd)/config/scanner.yml:/app/config/scanner.yml:ro" `
  scanner-agent-image
```

Проверка:

```bash
curl http://localhost:8001/health
```

Ожидаемый ответ:

```json
{"status":"ok"}
```

Проверка защищенного endpoint:

```bash
curl -i http://localhost:8001/jobs/test
curl -i -H "X-Scanner-Agent-Token: test-secret" http://localhost:8001/jobs/test
```

Первый запрос должен вернуть `401`, второй пройдет auth и для неизвестной job вернет `404`.

## Шаг 3. Запустить web UI

Создай secret file:

```bash
mkdir -p secrets
printf '%s\n' 'test-secret' > secrets/local-agent.token
```

`config/agents.yml`:

```yaml
agents:
  - id: local
    name: Local Agent
    base_url: http://localhost:8001
    token_file: /app/secrets/local-agent.token
```

Запусти `web UI` со смонтированными config и secrets:

```bash
docker run --rm \
  --name scanner-web-ui \
  -p 8000:8000 \
  -v "$(pwd)/runtime:/app/runtime" \
  -v "$(pwd)/config:/app/config" \
  -v "$(pwd)/secrets:/app/secrets:ro" \
  scanner-web-ui-image
```

```powershell
docker run --rm `
  --name scanner-web-ui `
  -p 8000:8000 `
  -v "$(pwd)/runtime:/app/runtime" `
  -v "$(pwd)/config:/app/config" `
  -v "$(pwd)/secrets:/app/secrets:ro" `
  scanner-web-ui-image
```

После запуска UI будет доступен:

```text
http://localhost:8000
```

## Как это работает

После отправки формы `web UI`:

1. читает выбранный `agent_id`;
2. находит agent в registry;
3. получает token из `token_env`, `token_file` или dev-only `token`;
4. проверяет выбранный agent через `GET /health`;
5. создает локальный scan record в `runtime/scans/<scan_id>/meta.json`;
6. отправляет `POST /scan` на выбранный `agent_base_url` с `X-Scanner-Agent-Token`;
7. сохраняет `agent_job_id`;
8. poll'ит `GET /jobs/{job_id}` у сохраненного `agent_base_url` с тем же token;
9. после `finished` получает JSON через `GET /jobs/{job_id}/result`;
10. скачивает HTML через `GET /jobs/{job_id}/report`;
11. сохраняет локальные snapshots `result.json` и `result.html`.

Уже созданный scan продолжает использовать `agent_base_url` из своего `meta.json`. Сам token в `meta.json` не сохраняется.

Token не фиксируется на весь scan: перед каждым запросом к agent API `web UI` заново создает client и заново читает token source выбранного agent.

## Запуск scan из UI

Открой страницу:

```text
http://localhost:8000/scans/new
```

Заполни форму:

- `Server / Agent`: выбранный scanner-agent сервер.
- `Container`: имя контейнера Moodle, например `moodle`.
- `Root`: путь внутри контейнера, например `/bitnami/moodle`.
- `Web host`: опционально, нужен для `web_exposure`.
- `Config path`: путь к config внутри контейнера agent, обычно `/app/config/scanner.yml`.
- `Label`: опциональная подпись запуска.

Нажми `Start scan`.

## Metadata scan

В `runtime/scans/<scan_id>/meta.json` сохраняется привязка к agent:

```json
{
  "scan_id": "20260425T203534Z-1881438f",
  "status": "running",
  "agent_id": "moodle-server-1",
  "agent_name": "Moodle Server 1",
  "agent_base_url": "http://192.0.2.11:8001",
  "agent_job_id": "abc-123",
  "container": "moodle",
  "root": "/bitnami/moodle",
  "host": "mdemo.example.test:443",
  "config_path": "/app/config/scanner.yml"
}
```

Запрещено сохранять `agent_token`, `token` или значение token в metadata.

## Где смотреть результат

В UI:

- главная страница `/`;
- список запусков `/scans`;
- детальная страница `/scans/<scan_id>`;
- HTML-отчет `/scans/<scan_id>/report`;
- JSON snapshot `/scans/<scan_id>/json`.

Список scans показывает agent/server, container, target, status, findings и ссылки на artifacts.

## Где лежат артефакты

На стороне agent:

```text
runtime/jobs/<job_id>/
```

## Web UI admin config pages

The web UI now includes administrative pages for file-backed configuration:

- `/agents` shows configured scanner agents and can run `GET /health` checks with a per-agent timeout.
- `/config/scanner` edits `SCANNER_CONFIG_PATH` or `config/scanner.yml` by default.
- `/config/agents` edits `SCANNER_AGENTS_CONFIG_PATH` or `config/agents.yml` by default.

Both config editors validate YAML before saving, require the top-level document to be an object, create backups in `config/backups/`, and do not overwrite the current file if validation or backup creation fails.

Scanner config changes affect only new scans. Already running jobs are not restarted or modified.

When a scan is launched from the web UI, the UI sends a snapshot of the current `scanner.yml` to the selected `scanner-agent`. The agent writes that snapshot into `runtime/jobs/<job_id>/scanner.yml` and uses it for the job. This avoids accidental drift when the web UI and agent do not share the same `/app/config` volume. The `config_path` field remains in scan metadata and is still used as a fallback for older agents or direct agent API calls without `config_text`.

Scanner config can also be edited per agent. The `/config/scanner` page has a `Config target` selector:

- `Global default` edits `config/scanner.yml`.
- A concrete agent edits `config/scanner.d/<agent_id>.yml`.
- If an agent-specific file does not exist yet, the editor starts from the global config and saving creates the override.
- `Use global` removes an existing agent-specific override after creating a backup.

The overrides directory can be changed with `SCANNER_CONFIG_OVERRIDES_DIR`. By default it is `config/scanner.d`.

After `agents.yml` is saved through the UI, the in-process agent registry is reloaded and new agent choices are available without restarting the web UI.

Security note: these pages are administrative and must be available only to an administrator. The MVP does not include a production user/role system, so do not expose the web UI to the public internet without authentication, VPN/firewall restrictions, or reverse proxy access control.

На стороне web UI:

```text
runtime/scans/<scan_id>/
```

В директории scan будут:

- `meta.json`;
- `stdout.log`;
- `stderr.log`;
- `result.json`;
- `result.html`.

## Ошибки

Типовые ситуации:

- выбранный agent недоступен: scan не создается;
- `token_env` или `token_file` настроены неправильно: scan не создается;
- token неверный: agent вернет `403`;
- agent вернул ошибку при `POST /scan`: scan станет `failed`;
- job завершилась с ошибкой: UI покажет `Scan failed: <error from agent>`;
- agent потерял job после рестарта: UI покажет, что agent job не найден и agent мог быть перезапущен.

После рестарта `scanner-agent` in-memory статусы jobs теряются. Локальные snapshots в `web UI` остаются доступными, если `result.json` и `result.html` уже были скачаны.

## Smoke test с token

1. Запустить agent с token:

```bash
docker run --rm \
  --name scanner-agent \
  -p 8001:8080 \
  -e SCANNER_AGENT_TOKEN="test-secret" \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v ./runtime:/app/runtime \
  -v ./config:/app/config \
  scanner-agent-image
```

2. Создать secret file:

```bash
mkdir -p secrets
echo "test-secret" > secrets/local-agent.token
```

3. Создать `config/agents.yml`:

```yaml
agents:
  - id: local
    name: Local Agent
    base_url: http://localhost:8001
    token_file: /app/secrets/local-agent.token
```

4. Запустить `web UI`:

```bash
docker run --rm \
  -p 8000:8000 \
  -v ./runtime:/app/runtime \
  -v ./config:/app/config \
  -v ./secrets:/app/secrets:ro \
  scanner-web-ui-image
```

5. Проверить:

- UI видит agent;
- scan создается;
- job завершается;
- result скачивается;
- HTML report скачивается;
- token не отображается в UI и не попадает в `meta.json`.

## Отладка

Если scan не стартует:

1. Проверить health выбранного agent:

```bash
curl http://<agent-host>:8001/health
```

2. Проверить auth вручную:

```bash
curl -i -H "X-Scanner-Agent-Token: <token>" http://<agent-host>:8001/jobs/test
```

3. Проверить, что `web UI` видит тот же URL, который указан в `config/agents.yml`.
4. Проверить, что env/file с token доступен внутри контейнера `web UI`.
5. Проверить, что контейнер Moodle существует на сервере выбранного agent:

```bash
docker ps
```

6. Проверить, что путь существует внутри контейнера:

```bash
docker exec moodle test -d /bitnami/moodle
```

7. Посмотреть локальные артефакты UI:

```text
runtime/scans/<scan_id>/stdout.log
runtime/scans/<scan_id>/stderr.log
runtime/scans/<scan_id>/meta.json
```

8. Посмотреть agent-артефакты на выбранном сервере:

```text
runtime/jobs/<job_id>/
```
