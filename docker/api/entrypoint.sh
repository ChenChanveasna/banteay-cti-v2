#!/bin/sh
# Make the schema right, then serve (ADR 0053). The database is up already (compose waits for its healthcheck).
# --ensure: an empty database is built from the migrations; a matching one only gets what is pending (existing
# tables are never touched); one that differs stops the container with the reasons (BANTEAY_DB_ON_MISMATCH=fail,
# the default) or is dropped and rebuilt (=reset, destroys all data). A broken schema is never served.
#
# BANTEAY_SCHEDULER (from .env): `on` (default) collects feeds and runs scheduled searches in this container,
# which spends source quota and can send Telegram alerts; `off` serves without it, as `banteay serve
# --no-scheduler` does locally (demos, UI checks). Any other value stops the container: a typo must not
# leave the scheduler on by accident.
set -e
case "${BANTEAY_SCHEDULER:-on}" in
    on)  schedule="" ;;
    off) schedule="--no-scheduler" ;;
    *)   echo "BANTEAY_SCHEDULER must be 'on' or 'off', not '${BANTEAY_SCHEDULER}'" >&2; exit 2 ;;
esac
python -m banteay.db.migrate --ensure
# $schedule unquoted on purpose: empty means no argument at all.
exec banteay serve --host 0.0.0.0 --port 8000 $schedule
