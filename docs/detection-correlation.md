# Offline detection correlation

The baseline assessment can correlate normalized Suricata EVE and Zeek JSON
alerts with explicit rules in a local JSON file. The correlator is read-only:
it does not connect to sensors, devices, SIEMs or external services.

## Rule contract

The JSON document has exactly two root fields: `version` (integer `1`) and
`rules` (1–500 rule objects). Each rule has a unique `id`, an ATT&CK for ICS
`technique_id`, and exactly one exact matcher: `signature` or
`signature_id`. The optional `protocol` field is matched exactly.

**Protocol matcher caveat.** Suricata EVE `alert` records are normalized
without a protocol label, so a rule that declares `protocol` can never match
EVE telemetry — omit the field for EVE sources. Zeek records carry a protocol
label only when the source log declares one (`service` field on notices).
Rules with a `protocol` field are valid for normalized-jsonl telemetry that
explicitly labels each event. This is exact matching, not a defect: port- or
protocol-name inference is deliberately out of scope.

No fuzzy matching, port inference, automatic ATT&CK mapping or rule generation
is performed. Keep rule provenance and sensor version under configuration
management alongside the rules file.

## Asset correlation

An alert is linked to a twin asset only when its source or destination IP
exactly equals an IP explicitly declared in the simulation twin. Unlinked
alerts remain evidence but cannot be reported as asset-confirmed.

## Status semantics

- `confirmed`: all configured rules matched alerts and every matching rule
  has at least one alert endpoint linked to a declared twin asset.
- `partial`: some configured detection evidence matched, but at least one
  configured rule did not match or an alert could not be linked to an asset.
- `not_observed`: telemetry was loaded, but none of the configured rules
  matched an observed alert.
- `inconclusive`: telemetry or explicit detection rules were not supplied.

A rule match confirms only that the exported sensor record contains the exact
configured alert signature/ID. It is not proof that the underlying activity
was malicious or that the alert is a true positive.
