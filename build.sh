#!/bin/sh
set -e

if ! command -v gcc >/dev/null 2>&1; then
    echo "N/a gcc."
    exit 1
fi

gcc -std=c11 -O2 -Wall -Wextra -Werror ./rjakfis.c -o rjakfis
echo "Built ./rjakfis"
exec ./rjakfis