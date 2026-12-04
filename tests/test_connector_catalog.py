from integrations.connector_catalog import list_connector_capabilities


def test_connector_catalog_is_descriptive_and_covers_requested_families():
    result = list_connector_capabilities()
    assert result["authorization"] == "descriptive_only"
    ids = {item["id"] for item in result["connectors"]}
    assert {"android", "ios", "wifi", "scada-ot", "drone", "endpoint"} <= ids
    for item in result["connectors"]:
        assert item["implemented"]
        assert item["prohibited"]
        assert "write-device" not in item.get("implemented", [])


def test_scada_and_drone_capabilities_are_conservative():
    result = list_connector_capabilities()
    by_id = {item["id"]: item for item in result["connectors"]}
    assert "write-register" in by_id["scada-ot"]["prohibited"]
    assert "arm" in by_id["drone"]["prohibited"]
    assert "offline-evidence" in by_id["scada-ot"]["implemented"]
