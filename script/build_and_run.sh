#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:-run}
case "$mode" in
    run|--debug|--logs|--telemetry|--verify) ;;
    *) echo "usage: $0 [--debug|--logs|--telemetry|--verify]" >&2; exit 2 ;;
esac

# The Run action must never terminate or update the installed Oddjob.
app="$PWD/dist/Oddjob Dev.app"
if pgrep -x OddjobDev >/dev/null; then
    pkill -x OddjobDev
fi
./scripts/build-app.sh
if [ "$mode" = --debug ]; then
    exec lldb -- "$app/Contents/MacOS/OddjobDev"
fi
open -n "$app"
case "$mode" in
    --logs) exec /usr/bin/log stream --info --style compact --predicate 'process == "OddjobDev"' ;;
    --telemetry) exec /usr/bin/log stream --info --style compact --predicate 'subsystem == "dev.openadam.oddjob.dev"' ;;
    --verify) sleep 1; pgrep -x OddjobDev >/dev/null ;;
esac
