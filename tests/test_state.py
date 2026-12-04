"""TwinState tests: effects, applicability, revert verification."""

from __future__ import annotations

import pytest

from twin.state import StateOperationError, TwinState


def test_validate_state_effect_mirrors_runtime_clamps():
    """#108: the static validator rejects exactly what the runtime rejects."""
    from twin.state import validate_state_effect

    assert validate_state_effect("modify_parameter",
                                 {"parameter": "alarm_low", "value": -99.0})
    assert validate_state_effect("modify_parameter",
                                 {"parameter": "alarm_high", "value": 9999.0})
    assert validate_state_effect("modify_parameter",
                                 {"parameter": "alarm_high", "value": 100.0}) is None
    assert validate_state_effect("modify_parameter",
                                 {"parameter": "alarm_low", "value": 0.0}) is None
    assert validate_state_effect("write_value", {"value": 65536})
    assert validate_state_effect("write_value",
                                 {"register": "register_40001", "value": 65535}) is None
    assert validate_state_effect("change_mode", {"mode": "ATTACK"})
    assert validate_state_effect("change_mode", {"mode": "PROGRAM"}) is None
    assert validate_state_effect("alter_logic", {"version": ""})
    assert validate_state_effect("unknown-op", {}) is not None
    assert validate_state_effect("halt_device", {}) is None


def test_every_declared_technique_effect_applies_cleanly(water_twin, knowledge):
    """#108: every state effect declared by any registered technique must
    apply without StateOperationError against an applicable asset.

    The orchestrator applies effects unguarded, so one out-of-range data
    value used to abort a whole assessment (T0878's alarm band -99.0/9999.0
    against the 0..100 model clamp). The data is now checked at load time by
    the review gate and end-to-end here.
    """
    from twin.state import OP_APPLICABILITY, TwinState

    by_type: dict[str, str] = {}
    for asset in water_twin.assets.values():
        by_type.setdefault(asset.type, asset.id)

    applied = 0
    for tech in knowledge.techniques.values():
        for effect in tech.state_effects:
            asset_id = next(
                (by_type[t] for t in OP_APPLICABILITY[effect.op] if t in by_type),
                None)
            assert asset_id is not None, (tech.id, effect.op)
            state = TwinState(water_twin)
            delta = state.apply(tech.id, effect.op, asset_id, effect.params)
            assert delta is not None, (tech.id, effect.op, effect.params)
            applied += 1
    assert applied >= 30, applied


def test_state_initializes_baseline(water_twin):
    state = TwinState(water_twin)
    assert set(state.assets) == set(water_twin.assets)
    plc01 = state.asset_state("PLC-01")
    assert plc01.mode == "RUN"
    assert plc01.parameters["setpoint"] == 50.0
    assert plc01.control_enabled is True


def test_apply_write_value_records_delta(water_twin):
    state = TwinState(water_twin)
    delta = state.apply("T0856", "write_value", "PLC-01", {"value": 65535})
    assert delta.before == 0
    assert delta.after == 65535
    assert delta.field == "io.register_40001"


def test_apply_modify_parameter(water_twin):
    state = TwinState(water_twin)
    delta = state.apply("T0836", "modify_parameter", "PLC-01", {"value": 9.5})
    assert delta.before == 50.0
    assert delta.after == 9.5
    assert state.asset_state("PLC-01").parameters["setpoint"] == 9.5


def test_apply_not_applicable_op_returns_none(water_twin):
    state = TwinState(water_twin)
    # decouple_view is HMI-only; a PLC cannot carry it
    assert state.apply("T0832", "decouple_view", "PLC-01") is None
    assert state.deltas == []


def test_inhibit_safety_only_on_sis(water_twin):
    state = TwinState(water_twin)
    assert state.apply("T0837", "inhibit_safety", "SIS-01") is not None
    assert state.asset_state("SIS-01").safety_inhibited is True
    assert state.apply("T0837", "inhibit_safety", "PLC-01") is None


def test_unknown_op_raises(water_twin):
    state = TwinState(water_twin)
    with pytest.raises(StateOperationError):
        state.apply("T0000", "launch_missiles", "PLC-01")


def test_revert_all_restores_baseline_and_verifies(water_twin):
    state = TwinState(water_twin)
    state.apply("T0859", "establish_session", "EWS-01")
    state.apply("T0836", "modify_parameter", "PLC-01", {"value": 9.5})
    state.apply("T0858", "change_mode", "PLC-02", {"mode": "PROGRAM"})
    state.apply("T0832", "decouple_view", "HMI-01")
    state.apply("T0837", "inhibit_safety", "SIS-01")
    assert state.reverted_cleanly() is False
    revert_deltas = state.revert_all()
    assert revert_deltas
    assert state.reverted_cleanly() is True
    assert state.summary()["reverted_cleanly"] is True

@pytest.mark.parametrize("value", [float("nan"), float("inf"), -1, 101, True, "9.5"])
def test_modify_parameter_rejects_invalid_values(water_twin, value):
    state = TwinState(water_twin)
    with pytest.raises(StateOperationError):
        state.apply("T0836", "modify_parameter", "PLC-01", {"value": value})


@pytest.mark.parametrize("mode", ["RUNNING", "AUTO", "", None])
def test_change_mode_rejects_unknown_modes(water_twin, mode):
    state = TwinState(water_twin)
    with pytest.raises(StateOperationError):
        state.apply("T0858", "change_mode", "PLC-02", {"mode": mode})


@pytest.mark.parametrize("value", [-1, 65536, True, "42"])
def test_write_value_rejects_invalid_register_values(water_twin, value):
    state = TwinState(water_twin)
    with pytest.raises(StateOperationError):
        state.apply("T0856", "write_value", "PLC-01", {"value": value})


def test_modify_parameter_rejects_unknown_parameter(water_twin):
    state = TwinState(water_twin)
    with pytest.raises(StateOperationError, match="existing modeled parameter"):
        state.apply("T0836", "modify_parameter", "PLC-01",
                    {"parameter": "arbitrary_key", "value": 10})


def test_overstress_rejects_non_finite_value(water_twin):
    state = TwinState(water_twin)
    with pytest.raises(StateOperationError, match="finite"):
        state.apply("T0815", "overstress_process", "PLC-01", {"value": float("nan")})
