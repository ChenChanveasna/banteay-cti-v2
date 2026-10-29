#!/usr/bin/env bash
# Start or stop the whole development stack with one command.
#
#   scripts/banteay.sh              toggle: start everything if it is stopped, stop it if it is running
#   scripts/banteay.sh start        database, migrations, backend (:8000), UI (:5173)
#   scripts/banteay.sh stop         stop the UI, the backend and the containers (data is kept)
#   scripts/banteay.sh restart
#   scripts/banteay.sh status       what is running
#   scripts/banteay.sh logs         follow the backend and UI logs
#
# Options for start / toggle / restart:
#   --tor            also start the Tor proxy (dark-web search)
#   --no-scheduler   backend without scheduled feed collection and scheduled searches
#                    (with the scheduler, a start can spend source quota and send Telegram alerts)
#
# The backend and the UI run in the background; their logs and PID files are in local/run/.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN="$ROOT/local/run"
PY="$ROOT/.venv/bin/python"
API_URL="http://127.0.0.1:8000"
UI_URL="http://localhost:5173"

WITH_TOR=0
SERVE_ARGS=(--reload)

say()  { printf '\033[1m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }

# A PID file holds the process-group id of a background part (it was started with setsid).
running() { [[ -f "$RUN/$1.pid" ]] && kill -0 "$(cat "$RUN/$1.pid")" 2>/dev/null; }
port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

wait_for() {   # wait_for <name> <url> <seconds>
    local name=$1 url=$2 seconds=$3
    for ((i = 0; i < seconds; i++)); do
        curl -fsS -o /dev/null "$url" 2>/dev/null && return 0
        running "$name" || die "$name stopped while starting; see $RUN/$name.log"
        sleep 1
    done
    die "$name did not answer at $url within ${seconds}s; see $RUN/$name.log"
}

prerequisites() {
    command -v docker >/dev/null || die "docker is not installed"
    command -v npm >/dev/null || die "npm is not installed"
    command -v curl >/dev/null || die "curl is not installed"
    [[ -f "$ROOT/.env" ]] || warn ".env not found: copy .env.example to .env (API keys are optional)"
    if [[ ! -x "$PY" ]]; then
        say "creating the virtual environment (make setup)"
        make -C "$ROOT" setup
    fi
    if [[ ! -d "$ROOT/frontend/node_modules" ]]; then
        say "installing the UI packages (npm install)"
        (cd "$ROOT/frontend" && npm install)
    fi
}

start_bg() {   # start_bg <name> <dir> <command...>
    local name=$1 dir=$2
    shift 2
    # setsid: the part gets its own process group, so stop can end it with every child it spawned
    (
        cd "$dir" || exit 1
        setsid "$@" >"$RUN/$name.log" 2>&1 < /dev/null &
        echo $! >"$RUN/$name.pid"
    )
}

start() {
    mkdir -p "$RUN"
    prerequisites

    say "starting the database (127.0.0.1:5433)"
    make -C "$ROOT" --no-print-directory db-up
    say "applying migrations"
    make -C "$ROOT" --no-print-directory migrate

    if ((WITH_TOR)); then
        say "starting the Tor proxy (127.0.0.1:9055)"
        make -C "$ROOT" --no-print-directory tor-up
    fi

    if running backend; then
        say "backend already running"
    else
        port_busy 8000 && die "port 8000 is already in use by another program"
        say "starting the backend: $PY -m banteay.cli serve ${SERVE_ARGS[*]}"
        start_bg backend "$ROOT" "$PY" -m banteay.cli serve "${SERVE_ARGS[@]}"
        wait_for backend "$API_URL/api/v1/health" 60
    fi

    if running ui; then
        say "UI already running"
    else
        port_busy 5173 && die "port 5173 is already in use by another program"
        say "starting the UI"
        start_bg ui "$ROOT/frontend" npm run dev
        wait_for ui "$UI_URL" 60
    fi

    echo
    say "Banteay CTI is running"
    echo "    UI        $UI_URL"
    echo "    API docs  $API_URL/api/docs"
    echo "    logs      $RUN/backend.log, $RUN/ui.log   (scripts/banteay.sh logs)"
    echo "    stop      scripts/banteay.sh stop   (or run scripts/banteay.sh again)"
    echo "    no login yet? .venv/bin/banteay user create <name> --role admin"
}

stop_bg() {   # stop_bg <name>
    local name=$1 pgid
    if running "$name"; then
        pgid=$(cat "$RUN/$name.pid")
        say "stopping $name"
        kill -TERM -- "-$pgid" 2>/dev/null || true
        for ((i = 0; i < 10; i++)); do kill -0 "$pgid" 2>/dev/null || break; sleep 1; done
        kill -KILL -- "-$pgid" 2>/dev/null || true
    fi
    rm -f "$RUN/$name.pid"
}

stop() {
    stop_bg ui
    stop_bg backend
    say "stopping the containers (data is kept)"
    (cd "$ROOT" && docker compose stop db tor >/dev/null 2>&1) || true
    say "stopped"
}

container_state() {
    local state
    state=$(docker inspect -f '{{.State.Status}}' "banteay-cti-v2-$1-1" 2>/dev/null) || state="not created"
    echo "$state"
}

status() {
    printf '  %-10s %s\n' database "$(container_state db)"
    printf '  %-10s %s\n' tor "$(container_state tor)"
    if running backend; then printf '  %-10s running  %s\n' backend "$API_URL"; else printf '  %-10s stopped\n' backend; fi
    if running ui; then printf '  %-10s running  %s\n' ui "$UI_URL"; else printf '  %-10s stopped\n' ui; fi
}

logs() {
    [[ -f "$RUN/backend.log" || -f "$RUN/ui.log" ]] || die "no logs yet: start first"
    tail -n 30 -F "$RUN/backend.log" "$RUN/ui.log"
}

ACTION=toggle
for arg in "$@"; do
    case $arg in
        start | stop | restart | status | logs | toggle) ACTION=$arg ;;
        --tor) WITH_TOR=1 ;;
        --no-scheduler) SERVE_ARGS+=(--no-scheduler) ;;
        -h | --help) sed -n '2,17p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown argument: $arg (try --help)" ;;
    esac
done

case $ACTION in
    start) start ;;
    stop) stop ;;
    restart) stop; start ;;
    status) status ;;
    logs) logs ;;
    toggle) if running backend || running ui; then stop; else start; fi ;;
esac
