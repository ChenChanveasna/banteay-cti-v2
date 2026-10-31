#!/bin/sh
# Apply any pending migrations, then serve. The database is up already (compose waits for its healthcheck);
# a migration that fails stops the container, so a broken schema is never served.
set -e
python -m banteay.db.migrate
exec banteay serve --host 0.0.0.0 --port 8000
