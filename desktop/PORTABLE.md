# Claude Desktop через SSH для macOS, Linux и Windows

В этой версии работает [официальный клиент Claude Desktop для Linux](https://code.claude.com/docs/en/desktop-linux). Он запускается в локальном Linux-контейнере Podman, графическое окно отображается в локальной вкладке через noVNC. При открытии вкладки браузер получает картинку и передаёт ввод. Запросы к Claude выполняет клиент в контейнере. Публиковать порты Podman и устанавливать VNC-клиент не нужно.

| Система | Что потребуется |
| --- | --- |
| macOS 14+, Apple Silicon или Intel | Python 3.10+, Podman Machine, браузер для локального окна. Для Apple Silicon есть также [оболочка Swift](README.md). |
| Linux x86-64 или ARM64 | Python 3.10+, локальный rootless Podman с поддержкой user namespaces, графический браузер. Для minibrowser нужны зависимости WebKitGTK. |
| Windows x64 | Python 3.10+ с `py -3`, OpenSSH Client, [Podman для Windows](https://podman-desktop.io/docs/installation/windows-install) с локальной Linux-машиной WSL 2, браузер. Команды ниже выполняйте в PowerShell на Windows. |

## 1. Подготовить minibrowser

Используйте checkout со всеми сценариями и соответствующую сборку браузера. Сборка только из ZIP старого релиза может не знать `--desktop-profiles`. [Сборка из исходников](../README.md#сборка-и-проверка) и [настройка SSH-профилей](../cli/README.md#1-подготовить-профили) одинаковы для CLI и Desktop. Команды далее выполняются из корня репозитория.

На Mac и Windows, если машины `podman-machine-default` ещё нет, выполните `podman machine init`. Требуется режим rootless. Остановленную машину программа запустит сама. Под Linux запускайте Podman от обычного пользователя. Убедитесь, что в `podman info` указаны Linux и `rootless: true`.

**macOS и Linux**

```sh
export MINIBROWSER_BIN="$PWD/target/release/minibrowser"
"$MINIBROWSER_BIN" --desktop-profiles
podman info --format '{{.Host.Arch}} {{.Host.Security.Rootless}}'
```

**Windows PowerShell**

```powershell
$env:MINIBROWSER_BIN = (Resolve-Path .\target\release\minibrowser.exe).Path
& $env:MINIBROWSER_BIN --desktop-profiles
podman info --format '{{.Host.Arch}} {{.Host.Security.Rootless}}'
```

Если используете другой путь, задайте абсолютный путь в `MINIBROWSER_BIN`. На Mac по умолчанию используется `/Applications/minibrowser.app/Contents/MacOS/minibrowser`. На Windows и Linux система ищет программу в PATH и затем в `target/release`. Список должен содержать выбранный профиль SSH. Обычные SOCKS и HTTP-профили в нём отсутствуют.

## 2. Подготовить официальный пакет

Для создания образа нужен файл **20.3155.1** под архитектуру Linux-машины из шага 1. Сверяйте версию и архитектуру. Сборщик проверит SHA-256 и остановится при несовпадении. Программа Claude и её установщик в Git не входят.

| Podman | Официальный файл Anthropic | SHA-256 |
| --- | --- | --- |
| amd64 | [claude-desktop_20.3155.1_amd64.deb](https://downloads.claude.ai/claude-desktop/apt/stable/pool/main/c/claude-desktop/claude-desktop_20.3155.1_amd64.deb) | `b4182c37a38a98a48b48e0d578f4a5af97ec6994f9dc590a3487ee0ec4276a82` |
| arm64 | [claude-desktop_20.3155.1_arm64.deb](https://downloads.claude.ai/claude-desktop/apt/stable/pool/main/c/claude-desktop/claude-desktop_20.3155.1_arm64.deb) | `720978eb8ae541f20a95afa235dabae9e5bda75112775bf9db9ff207949ca948` |

Загрузите пакет через свой SSH-профиль и сохраните вне репозитория. Если файл уже есть, повторная загрузка не требуется. Пример для сервера `work-ssh` из SSH-конфига с проверенным ключом хоста. В Windows PowerShell 5.1 встроенное перенаправление вывода может испортить бинарный файл, поэтому для всех систем можно использовать Python. Сохраните следующий фрагмент во временный файл и замените имя сервера и архитектуру на свои.

```python
from pathlib import Path
import subprocess

arch = "amd64"  # arm64 для Apple Silicon
name = f"claude-desktop_20.3155.1_{arch}.deb"
base = "https://downloads.claude.ai/claude-desktop/apt/stable/pool/main/c/claude-desktop/"
with (Path.home() / "Downloads" / name).open("xb") as out:
    subprocess.run(["ssh", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
                    "work-ssh", "curl", "-fsSL", "--proto", "=https", base + name],
                   check=True, stdout=out)
```

Сборка загружает системные зависимости Debian. Пакет Claude устанавливается на следующем этапе без сети. Образ и служебные файлы создаются только локально. При смене версии проверьте подпись индекса Anthropic, обновите обе суммы в сборщике, версию в Containerfile и повторите сборку.

## 3. Собрать, проверить и запустить

**macOS и Linux**

```sh
arch=$(podman info --format '{{.Host.Arch}}')
python3 -IB desktop/build_portable.py "$HOME/Downloads/claude-desktop_20.3155.1_${arch}.deb"
./desktop/launch.sh --profile us_harness --network-test
./desktop/launch.sh --profile us_harness
```

**Windows PowerShell**

```powershell
$arch = podman info --format '{{.Host.Arch}}'
py -3 -IB desktop/build_portable.py "$HOME\Downloads\claude-desktop_20.3155.1_${arch}.deb"
.\desktop\launch.cmd --profile uae_harness --network-test
.\desktop\launch.cmd --profile uae_harness
```

Есть и прямой вызов `python3 -IB desktop/portable.py` или `py -3 -IB desktop/portable.py`. Без `--profile` терминал предлагает список профилей, если их несколько. Если автоматическое открытие браузера недоступно, запустите с `--no-open` и откройте выданную локальную ссылку в течение двух минут. Ссылка даёт доступ к экрану этого сеанса. Не пересылайте её.

- **Вход.** Откроется окно официального клиента. Внешние ссылки для авторизации открываются в Chromium в том же контейнере. Входите отдельно в каждом профиле. Встроенный вход через уже открытую вкладку minibrowser, доступ к экрану Mac и инструменты macOS доступны в [нативной оболочке Apple Silicon](README.md).
- **Файлы.** По умолчанию каталоги хоста не подключены. Добавьте `--workspace ./project`, чтобы открыть существующую папку только для чтения по пути `/workspace`. Для разрешения записи и удаления добавьте `--write`. Выбирайте отдельный каталог без ключей и служебных сокетов. Папка должна быть доступна из Podman. В Windows используйте путь на локальном диске. В Linux учитывайте права SELinux и права владельца.
- **Сеть.** При отсутствии туннеля запуск блокируется. Действуют [те же правила доменов](README.md#какие-запросы-идут-через-туннель), что и в версии для Mac. Имена Claude и Anthropic разрешаются на SSH-сервере. Для других публичных сайтов действует обычная сеть хоста. Тест проверяет оба маршрута, обрыв и восстановление до запуска клиента на одноразовом профиле.
- **Выход.** Нажмите Ctrl+C в терминале или закройте вкладку локального окна. Программа ждёт 12 секунд на переподключение, затем завершает контейнер. Саму машину Podman и другие профили она не останавливает.
- **Хранение.** Для каждого профиля выделен том `minibrowser-gui-<UUID>`. Файл ключа связки Linux хранится рядом с идентификатором образа в папке `minibrowser-desktop` под `~/Library/Application Support` на Mac, `%LOCALAPPDATA%` в Windows или `$XDG_DATA_HOME` (по умолчанию `~/.local/share`) на Linux. Не публикуйте эту папку или тома. Профили переносимого окна и Swift-оболочки разделены.
