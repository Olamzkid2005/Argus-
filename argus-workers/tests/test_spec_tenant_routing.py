"""Regression tests for SPEC backend routing of local (non-UUID) tenants.

The PostgreSQL ``spec_experiences.org_id`` column is a UUID. A local SQLite
engagement carries the placeholder tenant ``local``; recall for it used to
query the UUID column with ``local`` and fail with
``invalid input syntax for type uuid``. A non-UUID tenant must be served by the
local SQLite catalogue instead.
"""

from __future__ import annotations

from spec.store import (
    TenantRoutingSpecStore,
    _SQLiteSpecStore,
    is_postgres_tenant,
)


LOCAL_TENANT = "local"
UUID_TENANT = "00000000-0000-0000-0000-00000000c00a"


class _RecordingStore:
    backend = "postgres"

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def get(self, tenant_id: str, experience_id: str):
        self.calls.append(("get", tenant_id))
        return None

    def query(self, tenant_id: str, **kwargs):
        self.calls.append(("query", tenant_id))
        return []

    def list_all(self, tenant_id: str, **kwargs):
        self.calls.append(("list_all", tenant_id))
        return []


def test_tenant_shape_classification():
    assert is_postgres_tenant(UUID_TENANT) is True
    assert is_postgres_tenant(LOCAL_TENANT) is False
    assert is_postgres_tenant("") is False


def test_non_uuid_tenant_routes_to_local_sqlite(tmp_path):
    primary = _RecordingStore()
    local = _SQLiteSpecStore(str(tmp_path / "local-spec.db"))
    router = TenantRoutingSpecStore(primary, local)
    try:
        assert router.query(LOCAL_TENANT, record_kind="experience") == []
        assert router.list_all(LOCAL_TENANT) == []
        # The PostgreSQL store was never asked for a non-UUID tenant.
        assert primary.calls == []
        assert router.backend_for(LOCAL_TENANT) == "sqlite"
    finally:
        local.close()


def test_uuid_tenant_routes_to_primary(tmp_path):
    primary = _RecordingStore()
    local = _SQLiteSpecStore(str(tmp_path / "local-spec.db"))
    router = TenantRoutingSpecStore(primary, local)
    try:
        router.query(UUID_TENANT, record_kind="experience")
        assert primary.calls == [("query", UUID_TENANT)]
        assert router.backend_for(UUID_TENANT) == "postgres"
    finally:
        local.close()


def test_explicit_db_path_selects_sqlite_even_with_database_url(tmp_path, monkeypatch):
    from spec import store as store_module

    monkeypatch.setenv("DATABASE_URL", "postgresql://example/db")
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.setattr(store_module, "postgres_available", lambda: True)
    path = str(tmp_path / "explicit.db")
    chosen = store_module.get_spec_store(db_path=path)
    try:
        assert chosen.backend == "sqlite"
    finally:
        chosen.close()
