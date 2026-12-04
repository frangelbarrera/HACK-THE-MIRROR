"""Validate the 3 new raw-archive twins against the repo's own loader + schema.

Read-only: loads each YAML with twin.load_twin (which enforces simulation:true
AND enforce_endpoint_services=True), then prints meta + summary + quality
issues. Also checks ID uniqueness vs the 6 canonical twins.
"""
import sys
import traceback
from pathlib import Path

REPO = Path(__file__).resolve().parents[1] / "htm-wt-centaurus"
sys.path.insert(0, str(REPO))

import yaml  # noqa: E402

from twin.adapters.yaml_loader import load_twin  # noqa: E402
from twin.models import TwinComplexityError, TwinValidationError  # noqa: E402

CANONICAL_IDS = {
    "minimal-lab",
    "modbus-docker-lab",
    "multi-generation-water-plant",
    "multi-vendor-utility-twin",
    "power-substation-twin",
    "water-treatment-twin",
}

NEW_TWINS = [
    REPO / "intelligence-corpus/raw/andromeda-evolution/twin/labs/oil_gas_pipeline_lab.yaml",
    REPO / "intelligence-corpus/raw/andromeda-evolution/twin/labs/smart_building_lab.yaml",
    REPO / "intelligence-corpus/raw/andromeda-evolution/twin/labs/wind_farm_lab.yaml",
]

def asset_endpoint_issues(twin):
    """Re-derive the #133 endpoint-service reconciliation findings for reporting."""
    issues = []
    set(twin.zones) | set(twin.assets)
    for i, conn in enumerate(twin.connections):
        for endpoint, role in ((conn.src, "connects"), (conn.dst, "listens")):
            asset = twin.assets.get(endpoint)
            if asset is None:
                continue
            matched = any(
                s.protocol == conn.protocol
                and s.direction == role
                and (conn.port is None or s.port == conn.port)
                for s in asset.services
            )
            if not matched:
                issues.append(
                    f"conn[{i}] {conn.src}->{conn.dst} {conn.protocol}/{conn.port}: "
                    f"{role}-side '{endpoint}' has no matching service"
                )
    return issues

for path in NEW_TWINS:
    print("=" * 78)
    print(f"FILE: {path}")
    raw = yaml.safe_load(path.read_text())
    meta = raw.get("meta", {}) or {}
    print(f"  meta.id            = {meta.get('id')!r}")
    print(f"  meta.simulation    = {meta.get('simulation')!r}")
    print(f"  meta.industry      = {meta.get('industry')!r}")
    print(f"  meta.version       = {meta.get('version')!r}")
    print(f"  ID unique vs canonical = {meta.get('id') not in CANONICAL_IDS}")
    # IPs
    ips = sorted({a.get('ip') for a in (raw.get('assets') or []) if a.get('ip')})
    print(f"  asset IPs          = {ips}")
    # auth values used
    auths = sorted({s.get('auth') for a in (raw.get('assets') or []) for s in (a.get('services') or [])})
    print(f"  service auth values= {auths}")
    # attributes used
    attrs = sorted({k for a in (raw.get('assets') or []) for k in (a.get('attributes') or {}).keys()})
    print(f"  attribute keys     = {attrs}")
    # asset types
    types = sorted({a.get('type') for a in (raw.get('assets') or [])})
    print(f"  asset types        = {types}")
    # zone kinds
    zkinds = sorted({z.get('kind') for z in (raw.get('zones') or [])})
    print(f"  zone kinds         = {zkinds}")
    # protocols
    protos = sorted({p for a in (raw.get('assets') or []) for p in (a.get('protocols') or [])})
    print(f"  protocols declared = {protos}")
    # protocols-in-array-without-service
    mismatches = []
    for a in (raw.get('assets') or []):
        svcs = {s.get('protocol') for s in (a.get('services') or [])}
        missing = set(a.get('protocols') or []) - svcs
        if missing:
            mismatches.append(f"{a.get('id')}: protocols {sorted(missing)} have no service entry")
    print(f"  protocols-without-service = {mismatches or 'none'}")
    try:
        twin = load_twin(str(path))
        print("  LOAD RESULT        = OK (loader accepted)")
        s = twin.summary()
        print(f"  summary            = {s}")
        qi = twin.quality_issues()
        if qi:
            print(f"  quality_issues ({len(qi)}):")
            for q in qi:
                print(f"    - [{q.code}] {q.asset_id}: {q.message}")
        else:
            print("  quality_issues     = none")
        ep = asset_endpoint_issues(twin)
        if ep:
            print("  endpoint-service mismatches (should be 0, loader enforces):")
            for e in ep:
                print(f"    - {e}")
        else:
            print("  endpoint-service   = all connections reconciled")
    except (TwinValidationError, TwinComplexityError) as exc:
        print(f"  LOAD RESULT        = REJECTED by loader: {exc}")
        traceback.print_exc()
    except Exception as exc:  # noqa: BLE001
        print(f"  LOAD RESULT        = UNEXPECTED ERROR ({type(exc).__name__}): {exc}")
        traceback.print_exc()
    print()
