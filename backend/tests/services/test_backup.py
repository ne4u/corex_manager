"""Tests for the full-system export/restore backup service."""

import io
import json
import os
import zipfile

import pytest
from app.models.models import Backend, Certificate, Setting, User
from app.services.backup import (
    _ENC_MAGIC,
    _serialize_db,
    create_export,
    restore_export,
)
from tests.factories import make_backend, make_server


def _export_to_bytes(db, **kwargs):
    """Helper: call create_export and read the temp file into bytes, cleaning up."""
    tmp_path, encrypted = create_export(db, **kwargs)
    try:
        with open(tmp_path, "rb") as f:
            return f.read()
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------


def test_serialize_db_includes_config_tables(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    assert "backends" in snapshot
    assert "servers" in snapshot
    assert any(r["name"] == "web" for r in snapshot["backends"])


def test_serialize_db_excludes_users_without_secrets(db):
    db.add(User(username="admin", hashed_password="x", role="admin", is_admin=True))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=False, include_metrics=False)
    assert "users" not in snapshot


def test_serialize_db_includes_users_with_secrets(db):
    db.add(User(username="admin", hashed_password="secret_hash", role="admin", is_admin=True))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    assert "users" in snapshot
    assert any(r["username"] == "admin" for r in snapshot["users"])


def test_serialize_db_redacts_secret_fields(db):
    db.add(
        Certificate(
            name="test-cert",
            domain="example.com",
            provider="custom",
            dns_provider="cloudflare",
            dns_credentials={"CF_API_TOKEN": "super-secret-token"},
        )
    )
    db.commit()
    # Without secrets — dns_credentials should be redacted to None.
    snapshot = _serialize_db(db, include_secrets=False, include_metrics=False)
    cert_rows = snapshot.get("certificates", [])
    assert len(cert_rows) == 1
    assert cert_rows[0]["dns_credentials"] is None


def test_serialize_db_preserves_secret_fields_with_secrets(db):
    db.add(
        Certificate(
            name="test-cert",
            domain="example.com",
            provider="custom",
            dns_provider="cloudflare",
            dns_credentials={"CF_API_TOKEN": "super-secret-token"},
        )
    )
    db.commit()
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    cert_rows = snapshot.get("certificates", [])
    assert len(cert_rows) == 1
    assert cert_rows[0]["dns_credentials"] == {"CF_API_TOKEN": "super-secret-token"}


def test_serialize_db_filters_secret_settings(db):
    db.add(Setting(key="maxmind_license_key", value="ABC123_secret"))
    db.add(Setting(key="max_snapshots", value="10"))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=False, include_metrics=False)
    setting_keys = {r["key"] for r in snapshot.get("settings", [])}
    assert "maxmind_license_key" not in setting_keys
    assert "max_snapshots" in setting_keys


def test_serialize_db_includes_secret_settings_with_secrets(db):
    db.add(Setting(key="maxmind_license_key", value="ABC123_secret"))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    setting_keys = {r["key"] for r in snapshot.get("settings", [])}
    assert "maxmind_license_key" in setting_keys


def test_serialize_db_redacts_vector_sink_secrets(db):
    """enc:-prefixed options in vector_sinks must be stripped when secrets
    are excluded, but the sink row itself is kept (topology preserved)."""
    from app.models.logging import VectorSink
    from app.services import vector_pipeline as vp

    opts = vp.encrypt_sink_options("splunk_hec_logs", {"endpoint": "https://splunk:8088", "token": "hec-secret"})
    assert opts["token"].startswith("enc:")
    db.add(VectorSink(name="hec", type="splunk_hec_logs", source="corex", options=opts))
    db.commit()

    snapshot = _serialize_db(db, include_secrets=False, include_metrics=False)
    rows = snapshot.get("vector_sinks", [])
    assert len(rows) == 1
    assert rows[0]["name"] == "hec"
    assert "token" not in rows[0]["options"]
    assert rows[0]["options"]["endpoint"] == "https://splunk:8088"

    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    rows = snapshot.get("vector_sinks", [])
    assert rows[0]["options"]["token"].startswith("enc:")


def test_export_without_secrets_excludes_vector_toml(db, tmp_path, monkeypatch):
    """vector.toml embeds plaintext sink credentials — it must not appear in
    a backup that excludes secrets."""
    from app.core.config import get_settings

    s = get_settings()
    vpath = tmp_path / "vector" / "vector.toml"
    vpath.parent.mkdir(parents=True)
    vpath.write_text('default_token = "plaintext-secret"')
    (vpath.parent / "vector.toml.applied").write_text("x")
    monkeypatch.setattr(s, "VECTOR_CONFIG_PATH", str(vpath))

    archive = _export_to_bytes(db, include_secrets=False, include_metrics=False)
    names = zipfile.ZipFile(io.BytesIO(archive)).namelist()
    assert "config/vector.toml" not in names
    assert "config/vector.toml.applied" not in names

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)
    zf = zipfile.ZipFile(io.BytesIO(archive))
    assert "config/vector.toml" in zf.namelist()


def test_serialize_db_excludes_metrics_by_default(db):
    from app.models.models import AuditEvent, MetricSnapshot, WafMetric

    db.add(MetricSnapshot(process_info={}, stats=[]))
    db.add(WafMetric(action="deny"))
    db.add(AuditEvent(action="test", method="POST", path="/api/v1/test"))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=False)
    assert "metric_snapshots" not in snapshot
    assert "waf_metrics" not in snapshot
    assert "audit_events" not in snapshot


def test_serialize_db_includes_metrics_when_requested(db):
    from app.models.models import MetricSnapshot, WafMetric

    db.add(MetricSnapshot(process_info={}, stats=[]))
    db.add(WafMetric(action="deny"))
    db.commit()
    snapshot = _serialize_db(db, include_secrets=True, include_metrics=True)
    assert "metric_snapshots" in snapshot
    assert "waf_metrics" in snapshot


# ---------------------------------------------------------------------------
# Export / Restore roundtrip
# ---------------------------------------------------------------------------


def test_export_returns_valid_zip(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)
    assert isinstance(archive, bytes)
    zf = zipfile.ZipFile(io.BytesIO(archive), "r")
    assert "manifest.json" in zf.namelist()
    assert "db.json" in zf.namelist()
    manifest = json.loads(zf.read("manifest.json"))
    assert manifest["version"] == 1
    assert manifest["include_secrets"] is True
    assert manifest["include_metrics"] is False
    assert manifest["encrypted"] is False


def test_export_db_json_uses_zip64(db, monkeypatch):
    """db.json can exceed the 4 GiB classic-ZIP entry limit on installs with
    large tables. The streaming zf.open() must pass force_zip64=True so the
    local header reserves the 64-bit size field up front."""
    original_open = zipfile.ZipFile.open
    seen: dict[str, bool] = {}

    def _spy(self, name, mode="r", pwd=None, *, force_zip64=False):
        if name == "db.json" and "w" in mode:
            seen["force_zip64"] = force_zip64
        return original_open(self, name, mode, pwd, force_zip64=force_zip64)

    monkeypatch.setattr(zipfile.ZipFile, "open", _spy)
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)
    assert seen.get("force_zip64") is True
    # Archive is still a valid, readable zip.
    zf = zipfile.ZipFile(io.BytesIO(archive), "r")
    assert "db.json" in zf.namelist()


def test_export_roundtrip_restores_db(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id, name="s1", address="10.0.0.1")
    db.add(Setting(key="max_snapshots", value="15"))
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)

    # Mutate the DB so we can verify restore overwrites.
    db.query(Backend).delete()
    db.query(Setting).filter(Setting.key == "max_snapshots").delete()
    db.commit()
    assert db.query(Backend).count() == 0

    # Restore (without applying config — no HAProxy in test env).
    result = restore_export(db, archive, apply_config=False)
    assert result["status"] == "ok"
    assert result["tables_restored"] > 0

    # Verify data was restored.
    restored_backend = db.query(Backend).filter(Backend.name == "web").first()
    assert restored_backend is not None
    restored_setting = db.query(Setting).filter(Setting.key == "max_snapshots").first()
    assert restored_setting is not None
    assert restored_setting.value == "15"


def test_export_without_secrets_excludes_users(db):
    db.add(User(username="admin", hashed_password="x", role="admin", is_admin=True))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=False, include_metrics=False)
    zf = zipfile.ZipFile(io.BytesIO(archive), "r")
    db_snapshot = json.loads(zf.read("db.json"))
    assert "users" not in db_snapshot


def test_export_with_secrets_includes_users(db):
    db.add(User(username="admin", hashed_password="x", role="admin", is_admin=True))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)
    zf = zipfile.ZipFile(io.BytesIO(archive), "r")
    db_snapshot = json.loads(zf.read("db.json"))
    assert "users" in db_snapshot


# ---------------------------------------------------------------------------
# Password encryption
# ---------------------------------------------------------------------------


def test_password_encryption_roundtrip(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False, password="my-secret-pass")
    # Should start with the encryption magic header.
    assert archive[: len(_ENC_MAGIC)] == _ENC_MAGIC

    # Restore with correct password.
    result = restore_export(db, archive, password="my-secret-pass", apply_config=False)
    assert result["status"] == "ok"
    assert db.query(Backend).filter(Backend.name == "web").first() is not None


def test_password_encryption_wrong_password_fails(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False, password="correct-pass")
    with pytest.raises(ValueError, match="Invalid password"):
        restore_export(db, archive, password="wrong-pass", apply_config=False)


def test_encrypted_archive_without_password_fails(db):
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False, password="correct-pass")
    with pytest.raises(ValueError, match="password-protected"):
        restore_export(db, archive, password=None, apply_config=False)


def test_unencrypted_archive_with_password_ignored(db):
    """Providing a password for an unencrypted archive should not error."""
    backend = make_backend(db, name="web")
    make_server(db, backend.id)
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False, password=None)
    # Should NOT start with magic header.
    assert archive[: len(_ENC_MAGIC)] != _ENC_MAGIC
    result = restore_export(db, archive, password="unused-password", apply_config=False)
    assert result["status"] == "ok"


# ---------------------------------------------------------------------------
# Restore replaces config
# ---------------------------------------------------------------------------


def test_restore_replaces_config(db):
    backend1 = make_backend(db, name="web1")
    make_server(db, backend1.id, name="s1", address="10.0.0.1")
    db.commit()

    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)

    # Add a second backend after export.
    backend2 = make_backend(db, name="web2")
    make_server(db, backend2.id, name="s2", address="10.0.0.2")
    db.commit()
    assert db.query(Backend).count() == 2

    # Restore — web2 should be gone, only web1 should remain.
    result = restore_export(db, archive, apply_config=False)
    assert result["status"] == "ok"
    assert db.query(Backend).count() == 1
    assert db.query(Backend).filter(Backend.name == "web1").first() is not None
    assert db.query(Backend).filter(Backend.name == "web2").first() is None


def test_restore_clears_dependent_rows_not_in_snapshot(db):
    """Regression: a no-metrics archive must restore cleanly when metrics-gated
    tables hold FKs into snapshot tables. On Postgres, audit_events rows
    referencing users caused DELETE FROM users to fail with a
    ForeignKeyViolation. Dependent non-snapshot tables are emptied because
    their rows would dangle after the restore."""
    from app.models.models import AuditEvent

    db.add(User(username="admin", hashed_password="x", role="admin", is_admin=True))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)

    # Post-export activity the archive does not capture.
    uid = db.query(User.id).filter_by(username="admin").scalar()
    db.add(AuditEvent(user_id=uid, username="admin", action="login", method="POST", path="/api/v1/auth/login"))
    db.commit()

    result = restore_export(db, archive, apply_config=False)
    assert result["status"] == "ok"
    assert db.query(AuditEvent).count() == 0
    assert db.query(User).filter_by(username="admin").first() is not None


def test_restore_clears_waf_rule_versions_not_in_snapshot(db):
    """waf_rule_versions -> waf_rules is another metrics-gated FK chain that
    must not block restoring a no-metrics archive."""
    from app.models.waf import WafRule, WafRuleVersion

    rule = WafRule(name="r1")
    db.add(rule)
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)

    db.add(WafRuleVersion(waf_rule_id=rule.id, version="v1", snapshot={}))
    db.commit()

    result = restore_export(db, archive, apply_config=False)
    assert result["status"] == "ok"
    assert db.query(WafRuleVersion).count() == 0
    assert db.query(WafRule).filter_by(name="r1").first() is not None


def test_restore_preserves_non_snapshot_tables_without_fks(db):
    """Runtime tables with no FKs into the snapshot (e.g. metric_snapshots)
    keep their rows across a restore — they are telemetry, not config."""
    from app.models.models import MetricSnapshot

    db.add(MetricSnapshot(process_info={}, stats=[]))
    db.commit()
    archive = _export_to_bytes(db, include_secrets=True, include_metrics=False)

    db.add(MetricSnapshot(process_info={}, stats=[{"x": 1}]))
    db.commit()

    result = restore_export(db, archive, apply_config=False)
    assert result["status"] == "ok"
    assert db.query(MetricSnapshot).count() == 2
