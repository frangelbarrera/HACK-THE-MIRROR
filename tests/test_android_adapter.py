from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from integrations.android_adapter import AndroidAdapterError, collect_android_facts


def _runner_factory():
    calls: list[dict[str, object]] = []

    def runner(command, **kwargs):
        calls.append({"command": command, **kwargs})
        if command[-1] == "get-state":
            return SimpleNamespace(stdout=b"device\n", stderr=b"", returncode=0)
        if "getprop" in command:
            return SimpleNamespace(
                stdout=(
                    b"[ro.product.model]: [Pixel Test]\n"
                    b"[ro.build.version.release]: [14]\n"
                    b"[ro.build.version.security_patch]: [2026-01-05]\n"
                ),
                stderr=b"",
                returncode=0,
            )
        if "logcat" in command:
            return SimpleNamespace(stdout=b"token=super-secret\nnormal event\n", stderr=b"", returncode=0)
        return SimpleNamespace(stdout=b"package:/data/app/example.apk=com.example.app\n", stderr=b"", returncode=0)

    return runner, calls


def test_android_identity_uses_only_fixed_read_only_adb_arguments(monkeypatch):
    runner, calls = _runner_factory()
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")

    result = collect_android_facts("serial-01", "device-identity", runner=runner)

    assert result["connector_id"] == "android-adb"
    assert result["device_write"] is False
    assert result["facts"]["model"] == "Pixel Test"
    assert calls[0]["command"] == ["adb", "-s", "serial-01", "get-state"]
    assert calls[1]["command"] == ["adb", "-s", "serial-01", "shell", "getprop"]
    assert all(call["shell"] is False for call in calls)
    assert all("command" not in call for call in calls[0].keys() if call != "command")


def test_android_logs_are_bounded_and_redacted(monkeypatch):
    runner, calls = _runner_factory()
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")

    result = collect_android_facts("serial-01", "diagnostic-logs", max_lines=10, runner=runner)

    assert "super-secret" not in " ".join(result["facts"])
    assert calls[-1]["command"][-5:] == ["-d", "-t", "10", "-v", "threadtime"]


def test_android_rejects_arbitrary_operations_before_adb(monkeypatch):
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")

    with pytest.raises(AndroidAdapterError, match="allowlist"):
        collect_android_facts("serial-01", "shell", runner=lambda *args, **kwargs: pytest.fail("ADB called"))


def test_android_fails_closed_when_adb_is_missing(monkeypatch):
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: None)

    with pytest.raises(AndroidAdapterError) as error:
        collect_android_facts("serial-01", "device-identity")

    assert error.value.code == "ANDROID_ADB_UNAVAILABLE"


def test_android_fails_closed_when_device_is_unauthorized(monkeypatch):
    calls = []

    def runner(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(stdout=b"unauthorized\n", stderr=b"unauthorized", returncode=1)

    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")
    with pytest.raises(AndroidAdapterError) as error:
        collect_android_facts("serial-01", "device-identity", runner=runner)

    assert error.value.code == "ANDROID_DEVICE_UNAUTHORIZED"
    assert len(calls) == 1


def test_android_timeout_is_typed(monkeypatch):
    def runner(command, **kwargs):
        if command[-1] == "get-state":
            return SimpleNamespace(stdout=b"device\n", stderr=b"", returncode=0)
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")
    with pytest.raises(AndroidAdapterError) as error:
        collect_android_facts("serial-01", "app-manifest", runner=runner)

    assert error.value.code == "ANDROID_TIMEOUT"


def test_android_security_settings_are_normalized_without_writes(monkeypatch):
    runner, calls = _runner_factory()
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")

    def settings_runner(command, **kwargs):
        calls.append({"command": command, **kwargs})
        if command[-1] == "get-state":
            return SimpleNamespace(stdout=b"device\n", stderr=b"", returncode=0)
        return SimpleNamespace(
            stdout=b"adb_enabled=1\ndevelopment_settings_enabled=0\nignored=value\n",
            stderr=b"",
            returncode=0,
        )

    result = collect_android_facts("serial-01", "security-settings", runner=settings_runner)

    assert result["facts"] == {"adb_enabled": "1", "development_settings_enabled": "0"}
    assert result["device_write"] is False
    assert calls[-1]["command"][-4:] == ["shell", "settings", "list", "global"]


def test_android_app_manifest_is_redacted_and_bounded(monkeypatch):
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")

    def runner(command, **kwargs):
        if command[-1] == "get-state":
            return SimpleNamespace(stdout=b"device\n", stderr=b"", returncode=0)
        return SimpleNamespace(
            stdout=b"package:/data/app/a.apk=com.example.app\nsecret=super-secret\n",
            stderr=b"",
            returncode=0,
        )

    result = collect_android_facts("serial-01", "app-manifest", runner=runner)

    assert result["facts"] == ["package:/data/app/a.apk=com.example.app", "secret=[REDACTED]"]
    assert result["record_count"] == 2


@pytest.mark.parametrize("device_id", [None, "../adb", ""])
def test_android_rejects_invalid_device_ids_before_adb(monkeypatch, device_id):
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")

    with pytest.raises(AndroidAdapterError, match="device_id"):
        collect_android_facts(device_id, "device-identity", runner=lambda *args, **kwargs: pytest.fail("ADB called"))


@pytest.mark.parametrize(
    ("operation", "max_bytes", "max_lines"),
    [("shell", 1024, 1), ("device-identity", 512, 1), ("device-identity", 1024, 0)],
)
def test_android_rejects_unsupported_or_unbounded_requests(monkeypatch, operation, max_bytes, max_lines):
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")

    with pytest.raises(AndroidAdapterError, match="(allowlist|max_bytes|max_lines)"):
        collect_android_facts("serial-01", operation, max_bytes=max_bytes, max_lines=max_lines)


def test_android_rejects_offline_device_and_does_not_run_operation(monkeypatch):
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(stdout=b"offline\n", stderr=b"", returncode=1)

    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")
    with pytest.raises(AndroidAdapterError) as error:
        collect_android_facts("serial-01", "device-identity", runner=runner)

    assert error.value.code == "ANDROID_DEVICE_OFFLINE"
    assert len(calls) == 1


def test_android_rejects_oversized_output_and_operation_errors(monkeypatch):
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")

    def oversized_runner(command, **kwargs):
        if command[-1] == "get-state":
            return SimpleNamespace(stdout=b"device\n", stderr=b"", returncode=0)
        return SimpleNamespace(stdout=b"x" * 2048, stderr=b"", returncode=0)

    with pytest.raises(AndroidAdapterError) as error:
        collect_android_facts("serial-01", "device-identity", max_bytes=1024, runner=oversized_runner)
    assert error.value.code == "ANDROID_OUTPUT_LIMIT"

    def failed_runner(command, **kwargs):
        if command[-1] == "get-state":
            return SimpleNamespace(stdout=b"device\n", stderr=b"", returncode=0)
        return SimpleNamespace(stdout=b"", stderr=b"token=hidden", returncode=1)

    with pytest.raises(AndroidAdapterError) as error:
        collect_android_facts("serial-01", "security-settings", runner=failed_runner)
    assert error.value.code == "ANDROID_OPERATION_FAILED"
    assert "hidden" not in str(error.value.details)


def test_android_reports_unavailable_state_without_running_operation(monkeypatch):
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")

    with pytest.raises(AndroidAdapterError) as error:
        collect_android_facts(
            "serial-01",
            "device-identity",
            runner=lambda *args, **kwargs: SimpleNamespace(stdout=b"unknown\n", stderr=b"", returncode=1),
        )

    assert error.value.code == "ANDROID_DEVICE_UNAVAILABLE"


@pytest.mark.parametrize("exception", [FileNotFoundError(), OSError("exec failed")])
def test_android_process_start_failures_are_typed(monkeypatch, exception):
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")

    def runner(command, **kwargs):
        raise exception

    with pytest.raises(AndroidAdapterError) as error:
        collect_android_facts("serial-01", "device-identity", runner=runner)

    assert error.value.code in {"ANDROID_ADB_UNAVAILABLE", "ANDROID_EXECUTION_FAILED"}


def test_android_accepts_text_output_and_ignores_malformed_identity_lines(monkeypatch):
    monkeypatch.setattr("integrations.android_adapter.shutil.which", lambda name: "/usr/bin/adb")

    def runner(command, **kwargs):
        if command[-1] == "get-state":
            return SimpleNamespace(stdout="device\n", stderr=None, returncode=0)
        return SimpleNamespace(stdout="malformed\n[bad]: [value]\n", stderr=None, returncode=0)

    result = collect_android_facts("serial-01", "device-identity", runner=runner)

    assert result["facts"] == {}
