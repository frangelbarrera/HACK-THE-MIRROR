import gzip
import importlib
import json
import lzma
from datetime import datetime, timedelta, timezone
from pathlib import Path

from intel.nvd_index.db import connect, ensure_schema, rebuild_fts, set_meta, upsert_records
from intel.nvd_index.search import intel_sync_status, lookup_cve, search_cves
from intel.nvd_index.sync import parse_nvd


def _record(cve_id="CVE-2099-0001", text="synthetic centrifugal pump", kev=0):
    return {
        "cve_id": cve_id, "published": "2099-01-01", "last_modified": "2099-01-01",
        "description_en": text, "cvss_version": "3.1", "cvss_base_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N", "severity": "CRITICAL", "kev": kev,
        "kev_date_added": "2099-01-02" if kev else None, "epss_score": 0.9,
        "epss_percentile": 0.99, "cpes_json": "[]", "cpes_truncated": 0,
        "source": "fixture", "source_retrieved_at": "2099-01-01",
    }


def _db(tmp_path):
    path = tmp_path / "nvd.sqlite"
    conn = connect(path)
    ensure_schema(conn)
    set_meta(conn, "built_at", datetime.now(timezone.utc).isoformat())
    conn.commit()
    return path, conn


def test_upsert_is_idempotent_and_kev_sticks(tmp_path):
    path, conn = _db(tmp_path)
    record = _record(kev=1)
    upsert_records(conn, [record, record])
    rebuild_fts(conn)
    assert conn.execute("select count(*) from cves").fetchone()[0] == 1
    assert lookup_cve(record["cve_id"], path=path)["kev"] is True
    conn.close()


def test_fts_finds_description_token(tmp_path):
    path, conn = _db(tmp_path)
    upsert_records(conn, [_record(text="synthetic turbine telemetry marker")])
    rebuild_fts(conn)
    set_meta(conn, "built_at", datetime.now(timezone.utc).isoformat())
    conn.commit()
    conn.close()
    result = search_cves("telemetry", path=path)
    assert result["count"] == 1
    assert result["results"][0]["description"].startswith("synthetic turbine")


def test_missing_db_returns_typed_error(tmp_path):
    assert lookup_cve("CVE-2099-0001", path=tmp_path / "missing.sqlite")["error"] == "INDEX_MISSING"


def test_stale_db_returns_typed_error_without_auto_sync(tmp_path):
    path, conn = _db(tmp_path)
    upsert_records(conn, [_record()])
    set_meta(conn, "built_at", (datetime.now(timezone.utc) - timedelta(hours=37)).isoformat())
    conn.commit()
    conn.close()
    assert lookup_cve("CVE-2099-0001", path=path)["error"] == "INDEX_STALE"
    assert search_cves("synthetic", path=path)["error"] == "INDEX_STALE"


def test_status_is_read_only(tmp_path):
    path, conn = _db(tmp_path)
    set_meta(conn, "built_at", datetime.now(timezone.utc).isoformat())
    conn.commit()
    conn.close()
    status = intel_sync_status(path=path)
    assert status["cve_count"] == 0
    assert status["age_hours"] is not None


def test_parse_synthetic_xz_fixture_and_upsert_idempotent(tmp_path):
    fixture = Path(__file__).parent / "fixtures" / "nvd" / "tiny-feed.xz"
    records = parse_nvd(fixture.read_bytes(), "2099-01-01T00:00:00+00:00")
    assert len(records) == 5
    path, conn = _db(tmp_path)
    upsert_records(conn, records)
    upsert_records(conn, records)
    rebuild_fts(conn)
    assert conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0] == 5
    assert conn.execute("SELECT COUNT(*) FROM cves_fts").fetchone()[0] == 5
    conn.close()


def test_batch_upsert_rebuilds_fts_once_without_duplicates(tmp_path):
    path, conn = _db(tmp_path)
    records = [
        _record(cve_id=f"CVE-2099-{index:04d}", text=f"batchmarker synthetic row {index}")
        for index in range(1, 21)
    ]
    upsert_records(conn, records)
    upsert_records(conn, records)
    rebuild_fts(conn)
    assert conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0] == 20
    assert conn.execute("SELECT COUNT(*) FROM cves_fts").fetchone()[0] == 20
    conn.close()
    assert search_cves("batchmarker", path=path)["count"] == 20


def test_parse_nvd_stops_at_50_unique_cpes_and_marks_truncation():
    matches = [{"criteria": f"cpe:2.3:a:synthetic:product:{index}:*:*:*:*:*:*:*"} for index in range(60)]
    item = {
        "id": "CVE-2099-0050",
        "descriptions": [{"lang": "en", "value": "synthetic CPE limit"}],
        "configurations": [{"nodes": [{"cpeMatch": matches}]}],
    }
    payload = lzma.compress(json.dumps({"cve_items": [item]}).encode("utf-8"))
    record = parse_nvd(payload, "2099-01-01T00:00:00+00:00")[0]
    assert len(json.loads(record["cpes_json"])) == 50
    assert record["cpes_truncated"] == 1


def test_sync_publishes_complete_temporary_database_offline(tmp_path, monkeypatch):
    sync_module = importlib.import_module("intel.nvd_index.sync")
    fixture = Path(__file__).parent / "fixtures" / "nvd" / "tiny-feed.xz"
    epss = gzip.compress(
        b"cve,epss,percentile,model_version\nCVE-2099-0001,0.4,0.7,2026-11-20\n"
    )
    fixture_digest = "sha256:" + __import__("hashlib").sha256(fixture.read_bytes()).hexdigest()
    asset_url = (
        "https://github.com/fkie-cad/nvd-json-data-feeds/releases/"
        "download/fixture-release/CVE-2099.json.xz"
    )
    monkeypatch.setattr(
        sync_module,
        "_release_assets",
        lambda transport, limits: ("fixture-release", {2099: (asset_url, fixture_digest)}),
    )

    class FakeTransport:
        def request(self, method, url, headers=None):
            from types import SimpleNamespace

            if url == asset_url:
                return SimpleNamespace(body=fixture.read_bytes())
            if url == sync_module.KEV_URL:
                return SimpleNamespace(body=b'{"vulnerabilities": []}')
            if url == sync_module.EPSS_URL:
                return SimpleNamespace(body=epss)
            raise AssertionError(f"unexpected URL in offline test: {url}")

    monkeypatch.setattr(sync_module, "_build_transport", lambda limits: FakeTransport())
    tmp_path.chmod(0o700)
    target = tmp_path / "var" / "intel" / "nvd.sqlite"
    result = sync_module.sync(db_path=target, years=[2099])
    assert result["cve_count"] == 5
    assert intel_sync_status(path=target)["cve_count"] == 5
    assert lookup_cve("CVE-2099-0001", path=target)["epss_score"] == 0.4
    assert search_cves("vulnerability", path=target)["count"] == 5
    assert target.parent.is_dir()
    assert target.parent.stat().st_mode & 0o022 == 0
    assert not Path(str(target) + ".tmp").exists()
