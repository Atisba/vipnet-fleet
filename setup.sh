#!/bin/sh
# Подготовка управляющего ПК. Не трогает удалённые АРМ.
set -eu
if [ "$(id -u)" -eq 0 ]; then
    echo 'Запустите setup.sh от обычного пользователя, без sudo.' >&2
    exit 1
fi
case "${1:-}" in
    ''|--init-only) ;;
    --help|-h) echo 'Использование: ./setup.sh [--init-only] (без установки зависимостей)'; exit 0 ;;
    *) echo 'Неизвестный параметр. Используйте ./setup.sh --help.' >&2; exit 2 ;;
esac
[ "$#" -le 1 ] || exit 2
cd "$(dirname "$0")"
umask 077
mkdir -p local/dst
# Не перезаписываем существующие настройки, даже пустые.
if [ -e config.local.json ] || [ -L config.local.json ]; then
    echo 'Найдена старая config.local.json: оставляем её без изменений.'
    if [ -e conf/settings.ini ]; then
        echo 'Внимание: есть также conf/settings.ini. Укажите --config при запуске.'
    fi
else
    if [ ! -e conf/settings.ini ] && [ ! -L conf/settings.ini ]; then
        (set -C; cat conf/settings.example.ini > conf/settings.ini)
        echo 'Создан conf/settings.ini — заполните настройки по комментариям.'
    else
        echo 'conf/settings.ini уже существует; не изменён.'
    fi
    if [ ! -e conf/dst-passwords.csv ] && [ ! -L conf/dst-passwords.csv ]; then
        (set -C; cat conf/dst-passwords.example.csv > conf/dst-passwords.csv)
        echo 'Создан conf/dst-passwords.csv — заполните пароли DST, если нужен режим обновления.'
    else
        echo 'conf/dst-passwords.csv уже существует; не изменён.'
    fi
fi
project_dir=$(pwd -P)
printf '\nКуда положить файлы (стандартные пути):\n'
printf '  DST-файлы: %s/local/dst/\n' "$project_dir"
printf '  RPM ViPNet: %s/local/\n' "$project_dir"
if [ -e config.local.json ] || [ -L config.local.json ]; then
    printf '  Прежние настройки: %s/config.local.json\n' "$project_dir"
    echo '  Для старых настроек оставьте действующие пути DST и CSV; они не изменены.'
else
    printf '  Настройки: %s/conf/settings.ini\n' "$project_dir"
    printf '  Пароли DST: %s/conf/dst-passwords.csv\n' "$project_dir"
    echo '  Если изменили путь dst_dir или имя CSV, ориентируйтесь на свои настройки.'
fi
echo '  PDF с паролями оставьте отдельно в защищённом каталоге.'
if [ "${1:-}" = '--init-only' ]; then
    echo 'Создание локальных файлов завершено. Для установки зависимостей: ./setup.sh'
    exit 0
fi
if command -v uv >/dev/null 2>&1; then
    if [ ! -x .venv/bin/python ]; then
        uv venv --python '>=3.8'
    fi
    uv pip install --python .venv/bin/python -r requirements.txt
else
    if [ ! -x .venv/bin/python ]; then
        python3 -m venv .venv
    fi
    .venv/bin/python -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else "Требуется Python 3.8 или новее")'
    .venv/bin/python -m pip install -r requirements.txt
fi
printf '\nПодготовка завершена.\n1. Заполните настройки и положите DST в local/dst (или укажите свою папку).\n2. ./run.sh --check-config — локальная проверка без подключения к АРМ.\n3. ./run.sh — меню управления; ./run.sh --audit — аудит всех сетей без установки.\n'
