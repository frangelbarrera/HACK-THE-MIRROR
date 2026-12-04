def test_new_protocol_records_are_loaded_and_resolvable(knowledge):
    expected = {
        "PROTO-PROFINET", "PROTO-ETHERCAT", "PROTO-IEC-61850-MMS",
        "PROTO-IEC-61850-GOOSE", "PROTO-IEC-61850-SV",
    }
    assert expected <= set(knowledge.protocols)
    assert knowledge.protocol_for("profinet") is not None
    assert knowledge.protocol_for("ethercat") is not None
    assert knowledge.protocol_for("iec-61850-mms").default_port == 102
    assert knowledge.protocol_for("iec-61850-goose").default_port is None
    assert knowledge.protocol_for("iec-61850-sv").default_port is None


def test_fins_protocol_record_is_loaded_and_resolvable(knowledge):
    proto = knowledge.protocol_for("fins")
    assert proto is not None
    assert proto.id == "PROTO-FINS"
    assert proto.default_port == 9600
    assert proto.posture_warnings
    for warning in proto.posture_warnings:
        assert warning.enables


def _item_can_match_fins_service(item):
    if "any_of" in item:
        return any(_item_can_match_fins_service(sub) for sub in item["any_of"])
    if "all_asset" in item:
        queries = item["all_asset"]
    elif "any_asset" in item:
        queries = item["any_asset"]
    else:
        queries = []
    for constraint in queries:
        for key in ("protocol", "service_protocol"):
            # An empty list means "no protocol restriction" in the engine
            # (engine/predicates.py checks `if query.protocols:`), so only a
            # non-empty list that omits the protocol excludes the service.
            protocols = constraint.get(key)
            if protocols and "fins" not in protocols:
                return False
    return True


def test_fins_enabled_techniques_do_not_exclude_fins_services(knowledge):
    proto = knowledge.protocol_for("fins")
    enabled = sorted(
        {tech_id for warning in proto.posture_warnings for tech_id in warning.enables}
    )
    assert enabled == ["T0827", "T0835", "T0836", "T0858", "T0882"]
    for tech_id in enabled:
        technique = knowledge.technique(tech_id)
        assert technique is not None, tech_id
        assert technique.preconditions, tech_id
        # Top-level precondition items combine with AND semantics, so every
        # item must remain satisfiable by an asset with a fins service;
        # otherwise the PROTO-FINS posture warnings could never activate the
        # technique. The 2026-11-12 audit found exactly this defect for
        # T0858/T0836/T0835 before 'fins' was added to their protocol lists
        # (documented decision: the W342 command categories OPERATING MODE
        # CHANGE, PARAMETER AREA WRITE and FORCED SET/RESET plus MEMORY AREA
        # WRITE support the three mappings).
        for item in technique.preconditions:
            assert _item_can_match_fins_service(item), (
                f"{tech_id} precondition item {item} excludes the fins "
                "protocol"
            )
