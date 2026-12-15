#!/bin/sh
# Запуск из каталога проекта даже при вызове по полному пути.
set -eu
cd "$(dirname "$0")"
if [ "$(id -u)" -eq 0 ]; then
    echo 'Запустите run.sh от обычного пользователя, без sudo.' >&2
    exit 1
fi
if [ ! -x .venv/bin/python ]; then
    echo 'Сначала выполните ./setup.sh для подготовки программы.' >&2
    exit 1
fi
exec .venv/bin/python vipnet_fleet.py "$@"
