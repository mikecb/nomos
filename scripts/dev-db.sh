#!/bin/bash
# Start a local PostgreSQL and create the development, test and load-test
# databases. Safe to run repeatedly. For Debian/Ubuntu machines where
# PostgreSQL is installed as a system service (run as root or with sudo).
set -euo pipefail

service postgresql start >/dev/null
until su postgres -c "pg_isready -q"; do sleep 1; done

q() { su postgres -c "psql -tAc \"$1\""; }

q "select 1 from pg_roles where rolname = 'nomos'" | grep -q 1 ||
  q "create role nomos login password 'nomos' createdb" >/dev/null
for db in nomos nomos_test nomos_load nomos_eval; do
  q "select 1 from pg_database where datname = '$db'" | grep -q 1 ||
    su postgres -c "createdb -O nomos $db"
done

echo "export NOMOS_DATABASE_URL=postgresql://nomos:nomos@localhost/nomos"
echo "export NOMOS_TEST_DATABASE_URL=postgresql://nomos:nomos@localhost/nomos_test"
echo "export NOMOS_LOAD_DATABASE_URL=postgresql://nomos:nomos@localhost/nomos_load"
echo "export NOMOS_EVAL_DATABASE_URL=postgresql://nomos:nomos@localhost/nomos_eval"
