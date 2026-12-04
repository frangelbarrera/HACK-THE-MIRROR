"""Versioned contract validation for ``knowledge/intelligence/sources.yaml``.

Schema v1 is the descriptive registry the runtime already loads: ``id``,
``organization``, ``type``, ``url`` plus optional ``notes``,
``machine_readable_url`` and ``versioned_ics_bundle_template``.

Schema v2 is additive: an entry MAY carry a ``contract`` block declaring the
operational dimensions a source contract requires (identity, access, security, usage
and freshness). Compatibility rules:

- v1 readers ignore keys they do not know, so every existing consumer keeps
  loading the v2 file unchanged; ``engine.kb._load_source_registry`` is not
  modified by this contract.
- unknown keys inside ``contract`` are findings, never silently accepted
  values; unknown or incomplete fields are never turned into invented data.
- a source without a verified contract is never reported as operational:
  operationality is defined exclusively by ``contract.status: operational``
  with a complete, read-only access block. Every contract block —
  operational or not — must carry the four dimension sections ``access``,
  ``security``, ``usage`` and ``freshness``, exactly like the JSON Schema
  document; an incomplete contract is a validation finding, so the
  connector registry rejects it with a typed error instead of failing
  later with a KeyError deep inside a connector.
- provider facts (rate limits, license, redistribution) are only recorded when
  they were actually documented; ``provider_documented: false`` forbids
  numeric provider limits so no quota can be invented.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from twin.strict_yaml import load_yaml_text

SUPPORTED_SCHEMA_VERSIONS = (1, 2)
CONTRACT_SCHEMA_VERSION = 2

CONTRACT_STATUSES = ("operational", "documented_reference")
ACCESS_METHODS = ("rest_api", "json_feed", "csv_feed", "web_portal", "repository")
OPERATION_METHODS = ("GET", "HEAD")
RESPONSE_FORMATS = ("json", "jsonl", "csv", "html", "xml", "atom", "rss", "text")
PARAMETER_TYPES = (
    "cve_id",
    "cve_id_list",
    "keyword",
    "date",
    "positive_integer",
    "free_text",
    "enum",
)
REDIRECT_POLICIES = ("never_follow",)
REDISTRIBUTION_STATUSES = ("permitted", "forbidden", "condition_review_pending", "unknown")
AUTOMATED_ACCESS_MODES = (
    "allowed_public_rate_limited",
    "lookup_only",
    "restricted",
    "unknown",
)
UPDATE_CADENCES = ("continuous", "daily", "on_release", "periodic", "unknown")

_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_MODULE_PATH = re.compile(r"^[a-z_][a-z0-9_]*(\.[a-z_][a-z0-9_]*)+$")
_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
_HEADER_TOKEN = re.compile(r"^[A-Za-z0-9-]+$")
_CONTENT_TYPE = re.compile(r"^[a-z0-9.-]+/[a-z0-9.+-]+$")

@dataclass(frozen=True)
class ContractFinding:
    """One validation problem, addressed by a registry-relative path."""

    code: str
    path: str
    message: str

    def __str__(self) -> str:  # pragma: no cover - trivial formatting
        return f"{self.code} at {self.path}: {self.message}"


@dataclass
class SourceRegistry:
    """Parsed sources registry plus its validation findings."""

    path: str
    schema_version: int
    reviewed_at: str
    sources: list[dict[str, Any]] = field(default_factory=list)
    findings: list[ContractFinding] = field(default_factory=list)
    contracts: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def ids(self) -> list[str]:
        return [entry.get("id", "") for entry in self.sources]

    @property
    def is_valid(self) -> bool:
        return not self.findings

    @property
    def operational_source_ids(self) -> set[str]:
        """Ids whose contract declares a complete, operational read-only access."""
        return {
            source_id
            for source_id, contract in self.contracts.items()
            if contract.get("status") == "operational"
        }


def load_source_registry(path: str | Path) -> SourceRegistry:
    """Load and validate a sources registry; malformed YAML raises ValueError."""
    target = Path(path)
    data = load_yaml_text(target.read_text(encoding="utf-8"), source=target.name)
    if not isinstance(data, dict):
        raise ValueError(f"{target.name}: registry must be a YAML mapping")
    findings = validate_source_registry(data)
    sources = data.get("sources") or []
    contracts = {
        entry["id"]: entry["contract"]
        for entry in sources
        if isinstance(entry, dict) and isinstance(entry.get("id"), str)
        and isinstance(entry.get("contract"), dict)
    }
    return SourceRegistry(
        path=str(target),
        schema_version=data.get("schema_version", 1),
        reviewed_at=str(data.get("reviewed_at", "")),
        sources=sources if isinstance(sources, list) else [],
        findings=findings,
        contracts=contracts,
    )


def validate_source_registry(data: Mapping[str, Any]) -> list[ContractFinding]:
    """Validate a parsed registry document and return all findings."""
    findings: list[ContractFinding] = []
    _validate_header(data, findings)
    sources = data.get("sources")
    if not isinstance(sources, list) or not sources:
        findings.append(ContractFinding(
            "REGISTRY_SOURCES", "sources", "'sources' must be a non-empty list"))
        return findings
    seen: set[str] = set()
    for index, entry in enumerate(sources):
        label = f"sources[{index}]"
        if not isinstance(entry, dict):
            findings.append(ContractFinding(
                "SOURCE_RECORD", label, "entry must be a mapping"))
            continue
        sid = entry.get("id")
        if not isinstance(sid, str) or not sid.strip():
            findings.append(ContractFinding("SOURCE_ID", label, "id must be a non-empty string"))
            continue
        if len(sid) > 128:
            findings.append(ContractFinding(
                "SOURCE_ID_LENGTH", f"{label}:{sid}",
                "id must be at most 128 characters (parity with the JSON Schema document)"))
        if sid in seen:
            findings.append(ContractFinding("SOURCE_ID_DUPLICATE", f"{label}:{sid}", "duplicate id"))
        seen.add(sid)
        _validate_entry(sid, entry, data.get("schema_version"), findings)
    return findings


_ENTRY_KEYS = frozenset((
    "id", "organization", "type", "url", "notes", "machine_readable_url",
    "versioned_ics_bundle_template", "contract"))
_HEADER_KEYS = frozenset((
    "schema_version", "reviewed_at", "authority_policy", "sources"))


def _reject_registry_unknown_keys(
    mapping: Mapping[str, Any], allowed: frozenset[str], path: str,
    code: str, findings: list[ContractFinding],
) -> None:
    """Parity with the JSON Schema's additionalProperties: false for the
    registry header and the source entries (the contract-level checker
    below keeps its own allowed-key rules)."""
    # repr as the sort key: YAML tolerates non-string keys, and sorting
    # mixed types with the default key order would raise a raw TypeError.
    for key in sorted((key for key in mapping if key not in allowed),
                      key=repr):
        findings.append(ContractFinding(
            code, f"{path}.{key!r}",
            "unknown key (the JSON Schema document sets "
            "additionalProperties: false)"))


def _validate_header(data: Mapping[str, Any], findings: list[ContractFinding]) -> None:
    _reject_registry_unknown_keys(
        data, _HEADER_KEYS, "registry", "REGISTRY_UNKNOWN_KEY", findings)
    version = data.get("schema_version")
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        findings.append(ContractFinding(
            "REGISTRY_SCHEMA_VERSION", "schema_version",
            f"must be one of {SUPPORTED_SCHEMA_VERSIONS}, got {version!r}"))
    reviewed_at = data.get("reviewed_at")
    if not isinstance(reviewed_at, str) or not _DATE.match(reviewed_at):
        findings.append(ContractFinding(
            "REGISTRY_REVIEWED_AT", "reviewed_at", "must be a YYYY-MM-DD date string"))


def _validate_entry(
    sid: str, entry: Mapping[str, Any], schema_version: Any, findings: list[ContractFinding]
) -> None:
    path = f"sources:{sid}"
    _reject_registry_unknown_keys(
        entry, _ENTRY_KEYS, path, "SOURCE_UNKNOWN_KEY", findings)
    _require_nonempty_str(entry, "organization", path, "SOURCE_ORGANIZATION", findings)
    _require_nonempty_str(entry, "type", path, "SOURCE_TYPE", findings)
    _require_https_url(entry, "url", path, "SOURCE_URL", findings)
    _require_https_url(
        entry, "machine_readable_url", path, "SOURCE_MACHINE_READABLE_URL", findings)
    _require_https_url(
        entry, "versioned_ics_bundle_template", path, "SOURCE_TEMPLATE_URL", findings)
    if "notes" in entry and not isinstance(entry["notes"], str):
        findings.append(ContractFinding("SOURCE_NOTES", f"{path}.notes", "must be a string"))
    contract = entry.get("contract")
    if contract is None:
        return
    if schema_version != CONTRACT_SCHEMA_VERSION:
        findings.append(ContractFinding(
            "CONTRACT_REQUIRES_V2", f"{path}.contract",
            "contract blocks require schema_version: 2"))
    if not isinstance(contract, dict):
        findings.append(ContractFinding(
            "CONTRACT_TYPE", f"{path}.contract", "must be a mapping"))
        return
    _validate_contract(sid, contract, findings)


def _validate_contract(sid: str, contract: Mapping[str, Any], findings: list[ContractFinding]) -> None:
    path = f"sources:{sid}.contract"
    _reject_unknown_keys(contract, ("schema_version", "status", "category", "data_types",
                                    "access", "security", "usage", "freshness"),
                         path, findings)
    if contract.get("schema_version") != CONTRACT_SCHEMA_VERSION:
        findings.append(ContractFinding(
            "CONTRACT_SCHEMA_VERSION", f"{path}.schema_version",
            f"must be {CONTRACT_SCHEMA_VERSION}"))
    status = contract.get("status")
    if status not in CONTRACT_STATUSES:
        findings.append(ContractFinding(
            "CONTRACT_STATUS", f"{path}.status",
            f"must be one of {CONTRACT_STATUSES}, got {status!r}"))
    _require_nonempty_str(contract, "category", path, "CONTRACT_CATEGORY", findings)
    _validate_data_types(contract, path, findings)
    # Parity with the JSON Schema document: every contract block carries
    # the four dimension sections. A contract that passes validation can
    # therefore be handed to the connector registry without KeyError risk.
    for section in ("access", "security", "usage", "freshness"):
        if section not in contract:
            findings.append(ContractFinding(
                "CONTRACT_MISSING_SECTION", f"{path}.{section}",
                f"the {section!r} section is required in every contract "
                "(parity with the JSON Schema document)"))
    access = contract.get("access")
    if not isinstance(access, dict):
        findings.append(ContractFinding(
            "CONTRACT_ACCESS_TYPE", f"{path}.access",
            "'access' must be a mapping (parity with the JSON Schema document)"))
        if status == "operational":
            findings.append(ContractFinding(
                "CONTRACT_OPERATIONAL_REQUIRES_ACCESS", path,
                "status operational requires a complete access contract"))
    else:
        _validate_access(sid, access, findings)
    _validate_contract_section(sid, "security", contract.get("security"),
                               _validate_security, "CONTRACT_SECURITY_TYPE", findings)
    _validate_contract_section(sid, "usage", contract.get("usage"),
                               _validate_usage, "CONTRACT_USAGE_TYPE", findings)
    _validate_contract_section(sid, "freshness", contract.get("freshness"),
                               _validate_freshness, "CONTRACT_FRESHNESS_TYPE", findings)


def _validate_contract_section(
    sid: str, name: str, section: Any, validator: Any, type_code: str,
    findings: list[ContractFinding],
) -> None:
    """Dispatch one optional contract section mapping to its validator."""
    if isinstance(section, dict):
        validator(sid, section, findings)
    elif section is not None:
        findings.append(ContractFinding(
            type_code, f"sources:{sid}.contract.{name}", "must be a mapping"))


def _validate_data_types(
    contract: Mapping[str, Any], path: str, findings: list[ContractFinding]
) -> None:
    data_types = contract.get("data_types")
    if not isinstance(data_types, list) or not data_types or not all(
            isinstance(item, str) and item for item in data_types):
        findings.append(ContractFinding(
            "CONTRACT_DATA_TYPES", f"{path}.data_types",
            "must be a non-empty list of strings"))


def _validate_access(sid: str, access: Mapping[str, Any], findings: list[ContractFinding]) -> None:
    path = f"sources:{sid}.contract.access"
    _reject_unknown_keys(access, ("method", "protocol", "host", "base_url", "read_only",
                                  "operations", "authentication"),
                         path, findings)
    if access.get("method") not in ACCESS_METHODS:
        findings.append(ContractFinding(
            "ACCESS_METHOD", f"{path}.method",
            f"must be one of {ACCESS_METHODS}, got {access.get('method')!r}"))
    if access.get("protocol") != "https":
        findings.append(ContractFinding(
            "ACCESS_PROTOCOL", f"{path}.protocol", "only https is allowed"))
    host = access.get("host")
    if not isinstance(host, str) or not host or not re.fullmatch(
            r"[a-z0-9.-]+", host):
        findings.append(ContractFinding(
            "ACCESS_HOST", f"{path}.host",
            "must be a lowercase bare hostname of [a-z0-9.-] without "
            "scheme, port or userinfo (parity with the JSON Schema pattern)"))
    base_url = _validate_access_target(sid, host, access, findings)
    read_only = access.get("read_only")
    if read_only is not True:
        findings.append(ContractFinding(
            "ACCESS_READ_ONLY", f"{path}.read_only",
            "intelligence connectors must declare read_only: true"))
    operations = access.get("operations")
    if not isinstance(operations, list) or not operations:
        findings.append(ContractFinding(
            "ACCESS_OPERATIONS", f"{path}.operations",
            "must be a non-empty list of operations"))
    elif base_url is not None:
        base_path = urlsplit(base_url).path
        for index, operation in enumerate(operations):
            _validate_operation(sid, base_path, index, operation, findings)
    authentication = access.get("authentication")
    if isinstance(authentication, dict):
        _validate_authentication(sid, authentication, findings)


def _validate_access_target(
    sid: str, host: Any, access: Mapping[str, Any], findings: list[ContractFinding]
) -> str | None:
    """Validate base_url/host consistency; return the base_url when usable."""
    path = f"sources:{sid}.contract.access"
    base_url = access.get("base_url")
    if not isinstance(base_url, str) or not base_url.startswith("https://"):
        findings.append(ContractFinding(
            "ACCESS_BASE_URL", f"{path}.base_url", "must be an https URL"))
        return None
    if isinstance(host, str) and urlsplit(base_url).hostname != host:
        findings.append(ContractFinding(
            "ACCESS_BASE_URL_HOST_MISMATCH", f"{path}.base_url",
            f"hostname must equal the declared host {host!r}"))
    elif urlsplit(base_url).username or urlsplit(base_url).port is not None:
        findings.append(ContractFinding(
            "ACCESS_BASE_URL_CREDENTIALS", f"{path}.base_url",
            "must not embed userinfo or a non-default port"))
    return base_url


def _validate_operation(
    sid: str, base_path: str, index: int, operation: Any, findings: list[ContractFinding]
) -> None:
    path = f"sources:{sid}.contract.access.operations[{index}]"
    if not isinstance(operation, dict):
        findings.append(ContractFinding("OPERATION_TYPE", path, "must be a mapping"))
        return
    _reject_unknown_keys(operation, ("id", "method", "path", "parameters",
                                     "response_format", "response_schema",
                                     "max_results", "normalizer"),
                         path, findings)
    _require_nonempty_str(operation, "id", path, "OPERATION_ID", findings)
    if operation.get("method") not in OPERATION_METHODS:
        findings.append(ContractFinding(
            "OPERATION_METHOD", f"{path}.method",
            f"read-only operations only; must be one of {OPERATION_METHODS}, "
            f"got {operation.get('method')!r}"))
    op_path = operation.get("path")
    if not isinstance(op_path, str) or not op_path.startswith("/"):
        findings.append(ContractFinding(
            "OPERATION_PATH", f"{path}.path", "must be an absolute path"))
    elif isinstance(base_path, str) and base_path and not (
            op_path == base_path or op_path.startswith(base_path + "/")):
        findings.append(ContractFinding(
            "OPERATION_PATH_OUTSIDE_BASE", f"{path}.path",
            f"must stay within the base_url path {base_path!r}"))
    parameters = operation.get("parameters")
    _validate_operation_parameters(sid, index, parameters, path, findings)
    if operation.get("response_format") not in RESPONSE_FORMATS:
        findings.append(ContractFinding(
            "OPERATION_RESPONSE_FORMAT", f"{path}.response_format",
            f"must be one of {RESPONSE_FORMATS}"))
    _require_nonempty_str(operation, "response_schema", path, "OPERATION_RESPONSE_SCHEMA",
                          findings)
    max_results = operation.get("max_results")
    if not isinstance(max_results, int) or isinstance(max_results, bool) or not (
            1 <= max_results <= 100000):
        findings.append(ContractFinding(
            "OPERATION_MAX_RESULTS", f"{path}.max_results",
            "must be an integer between 1 and 100000"))
    normalizer = operation.get("normalizer")
    if not isinstance(normalizer, str) or not _MODULE_PATH.match(normalizer):
        findings.append(ContractFinding(
            "OPERATION_NORMALIZER", f"{path}.normalizer",
            "must be a dotted python module path"))


def _validate_operation_parameters(
    sid: str, op_index: int, parameters: Any, path: str,
    findings: list[ContractFinding],
) -> None:
    if parameters is None:
        findings.append(ContractFinding(
            "OPERATION_PARAMETERS_REQUIRED", f"{path}.parameters",
            "parameters is required in every operation (parity with the "
            "JSON Schema document)"))
        return
    if not isinstance(parameters, list):
        findings.append(ContractFinding(
            "OPERATION_PARAMETERS", f"{path}.parameters", "must be a list"))
        return
    for p_index, parameter in enumerate(parameters):
        _validate_parameter(sid, op_index, p_index, parameter, findings)


def _validate_parameter(
    sid: str, op_index: int, p_index: int, parameter: Any, findings: list[ContractFinding]
) -> None:
    path = f"sources:{sid}.contract.access.operations[{op_index}].parameters[{p_index}]"
    if not isinstance(parameter, dict):
        findings.append(ContractFinding("PARAMETER_TYPE", path, "must be a mapping"))
        return
    _reject_unknown_keys(parameter, ("name", "type", "required"), path, findings)
    _require_nonempty_str(parameter, "name", path, "PARAMETER_NAME", findings)
    if parameter.get("type") not in PARAMETER_TYPES:
        findings.append(ContractFinding(
            "PARAMETER_TYPE_ENUM", f"{path}.type",
            f"must be one of {PARAMETER_TYPES}, got {parameter.get('type')!r}"))
    if parameter.get("required") is not None and not isinstance(parameter.get("required"), bool):
        findings.append(ContractFinding(
            "PARAMETER_REQUIRED_TYPE", f"{path}.required", "must be a boolean"))


def _validate_authentication(
    sid: str, authentication: Mapping[str, Any], findings: list[ContractFinding]
) -> None:
    path = f"sources:{sid}.contract.access.authentication"
    _reject_unknown_keys(authentication, ("required", "optional_key_env", "key_header"),
                         path, findings)
    required = authentication.get("required")
    if not isinstance(required, bool):
        findings.append(ContractFinding(
            "AUTH_REQUIRED_TYPE", f"{path}.required", "must be a boolean"))
    elif required and not authentication.get("optional_key_env"):
        findings.append(ContractFinding(
            "AUTH_KEY_ENV_REQUIRED", path,
            "authentication requiring a key must name a protected environment variable"))
    key_env = authentication.get("optional_key_env")
    if key_env is not None and (not isinstance(key_env, str) or not _ENV_NAME.match(key_env)):
        findings.append(ContractFinding(
            "AUTH_KEY_ENV_NAME", f"{path}.optional_key_env",
            "must be an environment variable NAME (uppercase), never a secret value"))
    key_header = authentication.get("key_header")
    if key_header is not None and (
            not isinstance(key_header, str) or not _HEADER_TOKEN.match(key_header)):
        findings.append(ContractFinding(
            "AUTH_KEY_HEADER", f"{path}.key_header", "must be a valid HTTP header name"))


def _validate_security(sid: str, security: Mapping[str, Any], findings: list[ContractFinding]) -> None:
    path = f"sources:{sid}.contract.security"
    _reject_unknown_keys(security, ("rate_limit", "client_min_request_interval_seconds",
                                    "response_max_bytes", "timeout_seconds", "max_retries",
                                    "max_concurrent_requests", "allowed_content_types",
                                    "redirect_policy", "circuit_breaker"),
                         path, findings)
    rate_limit = security.get("rate_limit")
    if not isinstance(rate_limit, dict):
        findings.append(ContractFinding(
            "SECURITY_RATE_LIMIT_TYPE", f"{path}.rate_limit", "must be a mapping"))
    else:
        _validate_rate_limit(sid, rate_limit, findings)
    _bounded_number(security, "client_min_request_interval_seconds", 0.1, 60, findings,
                    f"{path}.client_min_request_interval_seconds", allow_float=True)
    _bounded_number(security, "response_max_bytes", 1024, 52428800, findings,
                    f"{path}.response_max_bytes")
    _bounded_number(security, "timeout_seconds", 1, 120, findings, f"{path}.timeout_seconds")
    _bounded_number(security, "max_retries", 0, 5, findings, f"{path}.max_retries")
    _bounded_number(security, "max_concurrent_requests", 1, 8, findings,
                    f"{path}.max_concurrent_requests")
    content_types = security.get("allowed_content_types")
    if not isinstance(content_types, list) or not content_types or not all(
            isinstance(item, str) and _CONTENT_TYPE.match(item) for item in content_types):
        findings.append(ContractFinding(
            "SECURITY_CONTENT_TYPES", f"{path}.allowed_content_types",
            "must be a non-empty list of type/subtype strings"))
    if security.get("redirect_policy") not in REDIRECT_POLICIES:
        findings.append(ContractFinding(
            "SECURITY_REDIRECT_POLICY", f"{path}.redirect_policy",
            f"fail-closed connectors only accept {REDIRECT_POLICIES}"))
    breaker = security.get("circuit_breaker")
    if isinstance(breaker, dict):
        _reject_unknown_keys(breaker, ("failure_threshold", "cooldown_seconds"),
                             f"{path}.circuit_breaker", findings)
        _bounded_number(breaker, "failure_threshold", 1, 20, findings,
                        f"{path}.circuit_breaker.failure_threshold")
        _bounded_number(breaker, "cooldown_seconds", 30, 3600, findings,
                        f"{path}.circuit_breaker.cooldown_seconds")
    else:
        # Required, not optional: the connector registry reads it to build
        # the host policy, and a validated contract must never reach that
        # code with a missing mapping (the KeyError the four-section rule
        # already prevents for the other security fields).
        findings.append(ContractFinding(
            "SECURITY_CIRCUIT_BREAKER_TYPE", f"{path}.circuit_breaker",
            "must be a mapping with failure_threshold and cooldown_seconds "
            "(required: the connector registry reads it to build the host "
            "policy)"))


def _validate_rate_limit(
    sid: str, rate_limit: Mapping[str, Any], findings: list[ContractFinding]
) -> None:
    path = f"sources:{sid}.contract.security.rate_limit"
    _reject_unknown_keys(rate_limit, ("provider_documented",
                                      "requests_per_rolling_30s_without_key",
                                      "requests_per_rolling_30s_with_key"), path, findings)
    documented = rate_limit.get("provider_documented")
    if not isinstance(documented, bool):
        findings.append(ContractFinding(
            "RATE_LIMIT_DOCUMENTED_TYPE", f"{path}.provider_documented", "must be a boolean"))
        return
    without_key = rate_limit.get("requests_per_rolling_30s_without_key")
    with_key = rate_limit.get("requests_per_rolling_30s_with_key")
    numeric = [value for value in (without_key, with_key) if value is not None]
    if documented and not numeric:
        findings.append(ContractFinding(
            "RATE_LIMIT_DOCUMENTED_MISSING", path,
            "provider_documented: true requires the documented numeric limits"))
    if not documented and numeric:
        findings.append(ContractFinding(
            "RATE_LIMIT_INVENTED", path,
            "numeric provider limits are not allowed when provider_documented is false"))
    for key, value in (("requests_per_rolling_30s_without_key", without_key),
                       ("requests_per_rolling_30s_with_key", with_key)):
        if value is not None and (not isinstance(value, int) or isinstance(value, bool)
                                  or not 1 <= value <= 1000):
            findings.append(ContractFinding(
                "RATE_LIMIT_VALUE", f"{path}.{key}",
                "must be an integer between 1 and 1000"))


def _validate_usage(sid: str, usage: Mapping[str, Any], findings: list[ContractFinding]) -> None:
    path = f"sources:{sid}.contract.usage"
    _reject_unknown_keys(usage, ("license", "attribution", "redistribution",
                                 "automated_access", "conditions",
                                 "authority_classification", "limitations"),
                         path, findings)
    _require_nonempty_str(usage, "license", path, "USAGE_LICENSE", findings)
    _require_nonempty_str(usage, "attribution", path, "USAGE_ATTRIBUTION", findings)
    if usage.get("redistribution") not in REDISTRIBUTION_STATUSES:
        findings.append(ContractFinding(
            "USAGE_REDISTRIBUTION", f"{path}.redistribution",
            f"must be one of {REDISTRIBUTION_STATUSES}, got {usage.get('redistribution')!r}"))
    if usage.get("automated_access") not in AUTOMATED_ACCESS_MODES:
        findings.append(ContractFinding(
            "USAGE_AUTOMATED_ACCESS", f"{path}.automated_access",
            f"must be one of {AUTOMATED_ACCESS_MODES}, got {usage.get('automated_access')!r}"))
    _require_nonempty_str(usage, "conditions", path, "USAGE_CONDITIONS", findings)
    _require_nonempty_str(usage, "authority_classification", path,
                          "USAGE_AUTHORITY_CLASSIFICATION", findings)
    limitations = usage.get("limitations")
    if not isinstance(limitations, list) or not limitations or not all(
            isinstance(item, str) and item for item in limitations):
        findings.append(ContractFinding(
            "USAGE_LIMITATIONS", f"{path}.limitations",
            "must be a non-empty list of known-limitation strings"))


def _validate_freshness(
    sid: str, freshness: Mapping[str, Any], findings: list[ContractFinding]
) -> None:
    path = f"sources:{sid}.contract.freshness"
    _reject_unknown_keys(freshness, ("update_cadence", "response_version_field",
                                     "cache_ttl_seconds", "stale_after_seconds"),
                         path, findings)
    if freshness.get("update_cadence") not in UPDATE_CADENCES:
        findings.append(ContractFinding(
            "FRESHNESS_CADENCE", f"{path}.update_cadence",
            f"must be one of {UPDATE_CADENCES}, got {freshness.get('update_cadence')!r}"))
    _require_nonempty_str(freshness, "response_version_field", path,
                          "FRESHNESS_VERSION_FIELD", findings)
    ttl = freshness.get("cache_ttl_seconds")
    stale = freshness.get("stale_after_seconds")
    _bounded_number(freshness, "cache_ttl_seconds", 60, 2592000, findings,
                    f"{path}.cache_ttl_seconds")
    _bounded_number(freshness, "stale_after_seconds", 120, 2592000, findings,
                    f"{path}.stale_after_seconds")
    if isinstance(ttl, int) and isinstance(stale, int) and stale <= ttl:
        findings.append(ContractFinding(
            "FRESHNESS_STALE_BEFORE_TTL", f"{path}.stale_after_seconds",
            "must be greater than cache_ttl_seconds so stale is observable"))


def _reject_unknown_keys(
    mapping: Mapping[str, Any], allowed: tuple[str, ...], path: str,
    findings: list[ContractFinding],
) -> None:
    for key in mapping:
        if key not in allowed:
            findings.append(ContractFinding(
                "UNKNOWN_CONTRACT_KEY", f"{path}.{key}",
                f"unknown key; allowed keys are {list(allowed)}"))


def _require_nonempty_str(
    mapping: Mapping[str, Any], key: str, path: str, code: str,
    findings: list[ContractFinding],
) -> None:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        findings.append(ContractFinding(code, f"{path}.{key}", "must be a non-empty string"))


def _require_https_url(
    mapping: Mapping[str, Any], key: str, path: str, code: str,
    findings: list[ContractFinding],
) -> None:
    if key not in mapping:
        return
    value = mapping.get(key)
    if not isinstance(value, str) or not value.startswith("https://"):
        findings.append(ContractFinding(
            code, f"{path}.{key}", "must be an https URL when present"))


def _bounded_number(
    mapping: Mapping[str, Any], key: str, minimum: float, maximum: float,
    findings: list[ContractFinding], path: str, allow_float: bool = False,
) -> None:
    if key not in mapping:
        findings.append(ContractFinding(code="MISSING_CONTRACT_FIELD", path=path,
                                        message=f"{key} is required"))
        return
    value: Any = mapping.get(key)
    valid_type = isinstance(value, float) if allow_float else isinstance(value, int)
    if allow_float and isinstance(value, int) and not isinstance(value, bool):
        valid_type = True
    if not valid_type or isinstance(value, bool) or not minimum <= value <= maximum:
        findings.append(ContractFinding(
            "FIELD_RANGE", path, f"must be a number between {minimum} and {maximum}"))
