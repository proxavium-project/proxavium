"""Tests need a PostgreSQL test database and an nginx binary.
PROXAVIUM_TEST_DATABASE_URL=postgresql+psycopg://proxavium:proxavium@localhost/proxavium_test pytest"""
import os
import tempfile

# Never use the database from PROXAVIUM_DATABASE_URL - the tests drop all tables!
_test_url = os.environ.get("PROXAVIUM_TEST_DATABASE_URL", "postgresql+psycopg://proxavium:proxavium@localhost/proxavium_test")
if not _test_url.rsplit("/", 1)[-1].split("?")[0].endswith("_test"):
    raise SystemExit("PROXAVIUM_TEST_DATABASE_URL muss auf eine Datenbank zeigen, deren Name auf _test endet "
                     "(die Tests löschen alle Tabellen).")
os.environ["PROXAVIUM_DATABASE_URL"] = _test_url
os.environ["PROXAVIUM_DATA_DIR"] = tempfile.mkdtemp(prefix="proxavium-test-")  # never the real /data
os.environ["PROXAVIUM_MANAGE_NGINX"] = "false"   # tests only run nginx -t, nothing is started
os.environ["PROXAVIUM_HEALTHCHECKS"] = "false"

import pytest  # noqa: E402

from app import db as dbm  # noqa: E402
from app.config import settings  # noqa: E402


@pytest.fixture()
def db():
    # a session leaked by a failing test would block drop_all forever ("idle in transaction"):
    # terminate every other connection first; pool_pre_ping heals the engine pool afterwards
    with dbm.engine.connect() as c:
        c.exec_driver_sql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                          "WHERE datname = current_database() AND pid <> pg_backend_pid() "
                          "AND usename = current_user")   # own role only: monitoring tools may be superuser
        c.rollback()
    dbm.Base.metadata.drop_all(dbm.engine)
    dbm.init_db()
    settings.ensure_dirs()
    s = dbm.SessionLocal()
    yield s
    s.close()
