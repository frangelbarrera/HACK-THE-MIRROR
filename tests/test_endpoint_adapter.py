from integrations.endpoint_adapter import collect_local_endpoint_facts


def test_local_endpoint_adapter_returns_bounded_read_only_facts():
    result = collect_local_endpoint_facts()
    assert result["status"] == "ok"
    assert result["connector_id"] == "endpoint"
    assert result["transport"] == "local-read-only"
    assert result["live_connection"] is False
    assert result["device_write"] is False
    assert "system" in result["facts"]
    assert "No shell" in " ".join(result["limitations"])
