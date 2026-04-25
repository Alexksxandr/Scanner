# Web UI + scanner-agent

Этот файл описывает контейнерный сценарий, в котором:

- `scanner-agent` запускается в отдельном контейнере;
- `web UI` тоже запускается в отдельном контейнере;
- `web UI` работает как клиент `scanner-agent`;
- пользователь запускает scan из браузера и смотрит результат в UI.

Этот сценарий поддерживает размещение `scanner-agent` и `web UI` на разных серверах. Для HTML-отчёта `web UI` использует HTTP endpoint агента, а не прямой доступ к файловой системе агента.

## Что запускается

Нужно поднять два контейнера:

1. `scanner-agent` - HTTP API, которое реально выполняет сканирование.
2. `web UI` - интерфейс, который отправляет job в agent, poll'ит статус и показывает результат.

## Требования

- Docker должен быть доступен на сервере.
- Целевой Moodle должен работать в контейнере, например `moodle`.
- Для agent нужен Docker socket хоста.
- Для `web UI` должен быть задан адрес agent через `SCANNER_AGENT_BASE_URL`.
- Для обмена между контейнерами удобнее использовать общую Docker network.

## Шаг 1. Собрать image

```bash
docker build -f Dockerfile.agent -t scanner-agent-image .
docker build -f Dockerfile.web -t scanner-web-ui-image .
```

## Шаг 2. Создать общую сеть

```bash
docker network create scanner-net
```

Если сеть уже существует, этот шаг можно пропустить.

## Шаг 3. Запустить scanner-agent

```bash
mkdir -p runtime/jobs runtime/scans

docker run --rm \
  --name scanner-agent \
  --network scanner-net \
  -p 8081:8080 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(pwd)/runtime:/app/runtime" \
  -v "$(pwd)/config/scanner.yml:/app/config/scanner.yml:ro" \
  scanner-agent-image
```
```powershell
docker run --rm `
  --name scanner-agent `
  --network scanner-net `
  -p 8081:8080 `
  -v /var/run/docker.sock:/var/run/docker.sock `
  -v "$(pwd)/runtime:/app/runtime" `
  -v "$(pwd)/config/scanner.yml:/app/config/scanner.yml:ro" `
  scanner-agent-image
```
Проверка, что agent доступен:

```bash
curl http://localhost:8081/health
```

Ожидаемый ответ:

```json
{"status":"ok"}
```

## Шаг 4. Запустить web UI в отдельном контейнере

```bash
docker run --rm \
  --name scanner-web-ui \
  --network scanner-net \
  -p 8000:8000 \
  -e SCANNER_AGENT_BASE_URL=http://scanner-agent:8080 \
  -v "$(pwd)/runtime:/app/runtime" \
  scanner-web-ui-image
```

```powershell
docker run --rm `
  --name scanner-web-ui `
  --network scanner-net `
  -p 8000:8000 `
  -e SCANNER_AGENT_BASE_URL=http://scanner-agent:8080 `
  -v "$(pwd)/runtime:/app/runtime" `
  scanner-web-ui-image
```

После этого UI будет доступен по адресу:

```text
http://localhost:8000
```

## Как это работает

- браузер обращается к `web UI`;
- backend `web UI` вызывает `scanner-agent` по адресу из `SCANNER_AGENT_BASE_URL`;
- `scanner-agent` запускает scan job и опрашивается `web UI`;
- HTML-отчёт забирается из `scanner-agent` через API endpoint `/jobs/{job_id}/report`;
- результат сохраняется:
  - у agent в `runtime/jobs/<job_id>/`
  - у UI в `runtime/scans/<scan_id>/`

## Шаг 5. Запустить scan из UI

Открой страницу:

```text
http://localhost:8000/scans/new
```

Заполни форму:

- `Container`: имя контейнера Moodle, например `moodle`
- `Root`: путь внутри контейнера, например `/bitnami/moodle`
- `Web host`: опционально, нужен для `web_exposure`
- `Config path`: обычно `/app/config/scanner.yml`
- `Label`: опциональная подпись запуска

Нажми `Start scan`.

## Что происходит после запуска

После отправки формы `web UI`:

1. вызывает `POST /scan` у `scanner-agent`;
2. получает `job_id`;
3. сохраняет локальную запись scan в `runtime/scans/<scan_id>/`;
4. опрашивает agent по `GET /jobs/{job_id}`;
5. после `finished` получает результат через `GET /jobs/{job_id}/result`;
6. сохраняет локальный snapshot артефактов и показывает summary в UI.

## Где смотреть результат

В UI:

- главная страница `/`
- список запусков `/scans`
- детальная страница `/scans/<scan_id>`

На детальной странице отображаются:

- `job_id`
- текущий статус job
- `container`
- `root`
- `target_mode`
- findings summary
- instances summary
- raw JSON result
- кнопка `Open HTML report`, если HTML snapshot уже сохранён локально

## Где лежат артефакты

Артефакты agent:

```text
runtime/jobs/<job_id>/
```

Локальные артефакты web UI:

```text
runtime/scans/<scan_id>/
```

Там будут:

- `meta.json`
- `stdout.log`
- `stderr.log`
- `result.json`
- `result.html`

## Пример рабочего сценария

1. Поднять контейнер Moodle.
2. Запустить `scanner-agent` в контейнере `scanner-agent`.
3. Запустить `web UI` в контейнере `scanner-web-ui`.
4. Открыть `http://localhost:8000/scans/new`.
5. Указать:
   - `Container = moodle`
   - `Root = /bitnami/moodle`
   - `Web host = http://moodle` если контейнер доступен по имени в Docker network
   - или `Web host = http://host.docker.internal:8080`, если web endpoint опубликован на хост
6. Нажать `Start scan`.
7. Дождаться статуса `finished` на detail page.

## Важные замечания

- Если `Web host` не указан, основной scan выполнится, но `web_exposure` будет пропущен.
- `Root` должен быть путём внутри целевого контейнера, а не на хосте.
- `SCANNER_AGENT_BASE_URL` задаётся для `web UI` и не должен быть захардкожен в коде.
- `web UI` не требует Docker socket.
- `web UI` не требует прямого доступа к `runtime/jobs` на сервере агента.
- Если agent недоступен, UI покажет понятную ошибку вместо запуска scan.

## Отладка

Если scan не стартует:

1. проверить `curl http://localhost:8081/health`
2. проверить, что контейнер Moodle реально существует:

```bash
docker ps
```

3. проверить, что путь существует внутри контейнера:

```bash
docker exec moodle test -d /bitnami/moodle
```

4. посмотреть локальные артефакты UI:

```text
runtime/scans/<scan_id>/stdout.log
runtime/scans/<scan_id>/stderr.log
```

5. посмотреть agent-артефакты:

```text
runtime/jobs/<job_id>/
```
