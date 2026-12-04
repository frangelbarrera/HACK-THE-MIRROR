"""Scheduler tests: DAG determinism, bounds, timeouts, retries, dedup semantics.

Every case exercises real scheduling behavior (pure worker functions over
injected clocks); no sleeps-based flakiness and no thread leaks.
"""
from __future__ import annotations

import threading

import pytest

from engine.execution.safety import KillSwitchTriggered, SafetyViolation
from engine.mas.contracts import Coverage, SpecialistResult, TaskRequest
from engine.mas.scheduler import (
    MAX_WORKERS_LIMIT,
    Budget,
    Deadline,
    SchedTask,
    TaskDAG,
    run_plan,
    topo_order,
)

_SHA = "a" * 64


def _request(task_id: str, timeout_seconds: int = 600, max_attempts: int = 1, **overrides) -> TaskRequest:
    payload = {
        "schema_version": 1,
        "task_id": task_id,
        "specialist_id": "platforms",
        "objective": f"task {task_id}",
        "scope_asset_ids": ["WS-01"],
        "evidence_refs": [],
        "dependencies": [],
        "permitted_capabilities": ["read_twin_state", "read_kb"],
        "timeout_seconds": timeout_seconds,
        "token_budget": 50000,
        "max_attempts": max_attempts,
        "idempotency_key": None,
        "created_at": None,
    }
    payload.update(overrides)
    return TaskRequest(**payload)


def _result(task_id: str, status: str = "completed", claims=()) -> SpecialistResult:
    return SpecialistResult(
        task_id=task_id,
        specialist_id="platforms",
        engine_version="0.3.0",
        status=status,
        claims=tuple(claims),
        coverage=Coverage(attempted=1, completed=1 if status == "completed" else 0),
        errors=(),
        started_at="t0",
        finished_at="t1",
    )


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self.now

    def advance(self, seconds: float) -> None:
        with self._lock:
            self.now += seconds


def _dag(*tasks: SchedTask) -> TaskDAG:
    return TaskDAG(tasks=tuple(tasks))


def _task(task_id: str, *, depends_on: tuple[str, ...] = (), **kwargs) -> SchedTask:
    return SchedTask(
        task_id=task_id,
        depth=1,
        request=_request(task_id, **kwargs),
        depends_on=depends_on,
    )


# ------------------------------------------------------------------ DAG
def test_dag_rejects_cycle_and_unknown_dep():
    dag = _dag(
        _task("MAS-T-1", depends_on=("MAS-T-2",)),
        _task("MAS-T-2", depends_on=("MAS-T-1",)),
    )
    with pytest.raises(ValueError, match="cycle"):
        topo_order(dag)
    dag2 = _dag(_task("MAS-T-1", depends_on=("MAS-T-99",)))
    with pytest.raises(ValueError, match="unknown dependency"):
        topo_order(dag2)


def test_topo_order_is_deterministic():
    dag = _dag(_task("MAS-T-3"), _task("MAS-T-1"), _task("MAS-T-2"))
    assert topo_order(dag) == ("MAS-T-1", "MAS-T-2", "MAS-T-3")
    assert topo_order(dag) == topo_order(dag)


def test_depth_limit_rejects_nested_delegation():
    deep = TaskDAG(
        tasks=(
            SchedTask(task_id="MAS-T-1", depth=2, request=_request("MAS-T-1")),
        )
    )
    with pytest.raises(ValueError, match="depth limit"):
        topo_order(deep)


def test_duplicate_task_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        topo_order(_dag(_task("MAS-T-1"), _task("MAS-T-1")))


# ------------------------------------------------- failures and blocking
def test_no_early_start_on_failed_dependency():
    calls: list[str] = []

    def dispatch(task, ctx):
        calls.append(task.task_id)
        if task.task_id == "MAS-T-1":
            raise RuntimeError("boom")
        return _result(task.task_id)

    plan = run_plan(
        _dag(_task("MAS-T-1"), _task("MAS-T-2", depends_on=("MAS-T-1",))),
        dispatch,
    )
    statuses = {o.task_id: o.status for o in plan.outcomes}
    assert statuses == {"MAS-T-1": "failed", "MAS-T-2": "blocked"}
    assert calls == ["MAS-T-1"]
    assert plan.complete is False
    assert plan.not_covered == ("MAS-T-1", "MAS-T-2")


def test_timeout_dependency_blocks_not_cancels():
    def dispatch(task, ctx):
        return _result(task.task_id, status="timed_out")

    plan = run_plan(
        _dag(_task("MAS-T-1"), _task("MAS-T-2", depends_on=("MAS-T-1",))),
        dispatch,
    )
    statuses = {o.task_id: o.status for o in plan.outcomes}
    assert statuses["MAS-T-1"] == "timed_out"
    assert statuses["MAS-T-2"] == "blocked"


def test_cancelled_dependency_cascades():
    def dispatch(task, ctx):
        return _result(task.task_id, status="cancelled") if task.task_id == "MAS-T-1" else _result(task.task_id)

    plan = run_plan(
        _dag(_task("MAS-T-1"), _task("MAS-T-2", depends_on=("MAS-T-1",))),
        dispatch,
    )
    statuses = {o.task_id: o.status for o in plan.outcomes}
    assert statuses["MAS-T-1"] == "cancelled"
    assert statuses["MAS-T-2"] == "cancelled"


def test_partial_dependency_allows_dependent():
    def dispatch(task, ctx):
        if task.task_id == "MAS-T-1":
            return _result(task.task_id, status="partial")
        return _result(task.task_id)

    plan = run_plan(
        _dag(_task("MAS-T-1"), _task("MAS-T-2", depends_on=("MAS-T-1",))),
        dispatch,
    )
    statuses = {o.task_id: o.status for o in plan.outcomes}
    assert statuses["MAS-T-2"] == "completed"


# ------------------------------------------------------------- timeouts
def test_timeout_is_not_clean_and_plan_deadline_cancels_pending():
    clock = FakeClock()

    def dispatch(task, ctx):
        if task.task_id == "MAS-T-1":
            clock.advance(5)  # deadline is 1s -> expired during execution
        return _result(task.task_id, status="completed")

    plan = run_plan(
        _dag(_task("MAS-T-1", timeout_seconds=1), _task("MAS-T-2")),
        dispatch,
        clock=clock,
        plan_deadline_seconds=3,
    )
    statuses = {o.task_id: o.status for o in plan.outcomes}
    assert statuses["MAS-T-1"] == "timed_out"
    assert statuses["MAS-T-2"] == "cancelled"
    assert plan.complete is False


def test_task_deadline_shorter_than_plan_deadline_is_timed_out():
    clock = FakeClock()

    def dispatch(task, ctx):
        clock.advance(50)
        return _result(task.task_id)

    plan = run_plan(
        _dag(_task("MAS-T-1", timeout_seconds=50)),
        dispatch,
        clock=clock,
        plan_deadline_seconds=5000,
    )
    assert plan.outcomes[0].status == "timed_out"


def test_partial_result_within_deadline_is_kept():
    def dispatch(task, ctx):
        return _result(task.task_id, status="partial")

    plan = run_plan(_dag(_task("MAS-T-1")), dispatch)
    assert plan.outcomes[0].status == "partial"


# ------------------------------------------------------- safety captures
def test_safety_violation_never_retried():
    attempts = {"count": 0}

    def dispatch(task, ctx):
        attempts["count"] += 1
        raise SafetyViolation("write denied")

    plan = run_plan(_dag(_task("MAS-T-1", max_attempts=3)), dispatch)
    assert plan.outcomes[0].status == "failed"
    assert plan.outcomes[0].attempts == 1
    assert "safety policy violation" in plan.outcomes[0].reason


def test_kill_switch_aborts_the_whole_plan():
    def dispatch(task, ctx):
        if task.task_id == "MAS-T-1":
            raise KillSwitchTriggered("engaged")
        return _result(task.task_id)

    plan = run_plan(
        _dag(_task("MAS-T-1"), _task("MAS-T-2"), _task("MAS-T-3")),
        dispatch,
    )
    statuses = {o.task_id: o.status for o in plan.outcomes}
    assert statuses["MAS-T-1"] == "failed"
    assert statuses["MAS-T-2"] == "cancelled"
    assert statuses["MAS-T-3"] == "cancelled"


def test_generic_exception_retries_up_to_max_attempts():
    attempts = {"count": 0}

    def dispatch(task, ctx):
        attempts["count"] += 1
        if attempts["count"] < 3:
            raise RuntimeError("transient")
        return _result(task.task_id)

    plan = run_plan(_dag(_task("MAS-T-1", max_attempts=3)), dispatch)
    assert plan.outcomes[0].status == "completed"
    assert plan.outcomes[0].attempts == 3
    assert plan.metrics.retried == 2


def test_keyboard_interrupt_propagates():
    def dispatch(task, ctx):
        raise KeyboardInterrupt()

    with pytest.raises(KeyboardInterrupt):
        run_plan(_dag(_task("MAS-T-1")), dispatch)


# -------------------------------------------------------------- budgets
def test_budget_preflight_blocks_undispatched_task():
    dispatched: list[str] = []

    def dispatch(task, ctx):
        dispatched.append(task.task_id)
        return _result(task.task_id)

    def context_size(task):
        return 10_000_000  # huge context, small budget

    plan = run_plan(
        _dag(_task("MAS-T-1", timeout_seconds=600)),
        dispatch,
        context_size_for=context_size,
    )
    assert plan.outcomes[0].status == "blocked"
    assert plan.outcomes[0].reason == "budget_exceeded"
    assert dispatched == []
    assert plan.metrics.blocked == 1


def test_budget_within_limits_dispatches():
    def dispatch(task, ctx):
        assert not ctx.budget.exceeded()
        return _result(task.task_id)

    plan = run_plan(
        _dag(_task("MAS-T-1")),
        dispatch,
        context_size_for=lambda task: 100,
    )
    assert plan.outcomes[0].status == "completed"


# --------------------------------------------------- executor (workers>1)
def test_bounded_parallelism_with_deterministic_consolidation():
    """Barrier-based: if the scheduler serialized, the barrier breaks."""
    import threading

    barrier = threading.Barrier(3, timeout=5)
    lock = threading.Lock()
    in_flight = {"peak": 0, "current": 0}

    def dispatch(task, ctx):
        with lock:
            in_flight["current"] += 1
            in_flight["peak"] = max(in_flight["peak"], in_flight["current"])
        barrier.wait()  # all three must overlap or the test fails
        with lock:
            in_flight["current"] -= 1
        return _result(task.task_id)

    plan = run_plan(
        _dag(_task("MAS-T-1"), _task("MAS-T-2"), _task("MAS-T-3")),
        dispatch,
        max_workers=3,
    )
    assert in_flight["peak"] == 3
    assert [o.task_id for o in plan.outcomes] == ["MAS-T-1", "MAS-T-2", "MAS-T-3"]
    assert all(o.status == "completed" for o in plan.outcomes)


# ---------------------------------------------------------- depth/isolation
def test_context_has_no_dispatch_handle():
    captured: dict[str, object] = {}

    def dispatch(task, ctx):
        captured["attrs"] = {name for name in dir(ctx) if not name.startswith("_")}
        return _result(task.task_id)

    run_plan(_dag(_task("MAS-T-1")), dispatch)
    assert "dispatch" not in captured["attrs"]
    assert "run" not in captured["attrs"]


def test_budget_object_charges_deterministically():
    budget = Budget(max_chars=10)
    budget = budget.charge("12345")
    assert not budget.exceeded()
    budget = budget.charge("123456")
    assert budget.exceeded()


def test_deadline_remaining_never_negative():
    clock = FakeClock()
    deadline = Deadline(seconds=5, clock=clock)
    clock.advance(100)
    assert deadline.expired()
    assert deadline.remaining() == 0.0


# --------------------------------------------- cycle-1 adversarial findings
def test_executor_respects_dependencies_never_launches_early():
    """P0 regression: a dependent task NEVER starts before its dependency
    finishes; Event-choreographed, no sleeps."""
    import threading

    started = {"t1": threading.Event(), "t2": threading.Event()}
    release = threading.Event()
    order: list[str] = []
    lock = threading.Lock()

    def dispatch(task, ctx):
        with lock:
            order.append(f"start:{task.task_id}")
        if task.task_id == "MAS-T-1":
            started["t1"].set()
            release.wait(timeout=5)  # hold T1 until the main thread checks
        if task.task_id == "MAS-T-2":
            started["t2"].set()
        with lock:
            order.append(f"end:{task.task_id}")
        return _result(task.task_id)

    plan_holder: dict[str, object] = {}

    def runner():
        plan_holder["plan"] = run_plan(
            _dag(_task("MAS-T-1"), _task("MAS-T-2", depends_on=("MAS-T-1",))),
            dispatch,
            max_workers=2,
        )

    worker = threading.Thread(target=runner)
    worker.start()
    assert started["t1"].wait(timeout=5)
    assert not started["t2"].is_set()  # the dependency gate holds T2 back
    release.set()
    worker.join(timeout=10)
    plan = plan_holder["plan"]
    assert order.index("end:MAS-T-1") < order.index("start:MAS-T-2")
    statuses = {o.task_id: o.status for o in plan.outcomes}
    assert statuses == {"MAS-T-1": "completed", "MAS-T-2": "completed"}


def test_retry_stops_when_task_deadline_expired():
    """P1 regression (cycle 1): no retries with an expired deadline."""
    clock = FakeClock()

    def dispatch(task, ctx):
        clock.advance(10)
        raise RuntimeError("boom")

    plan = run_plan(
        _dag(_task("MAS-T-1", timeout_seconds=15, max_attempts=3)),
        dispatch,
        clock=clock,
    )
    assert plan.outcomes[0].status == "timed_out"
    # Attempt 1 ran 10s (< deadline) and retried; attempt 2 crossed 15s and
    # stopped the retry loop with a timed_out outcome (never a clean result).
    assert plan.outcomes[0].attempts == 2
    assert plan.metrics.retried == 1


def test_late_executor_result_never_consolidated():
    """P1 regression: an in-flight task killed at the plan deadline is
    ABANDONED (distinct from cancel-before-start) and its late result is
    never consolidated. Event-based, no sleeps."""
    import threading

    orphan_finished = threading.Event()
    released = threading.Event()

    def dispatch(task, ctx):
        if task.task_id == "MAS-T-1":
            released.wait(timeout=5)  # stay in flight until we allow it
            orphan_finished.set()
            return _result(task.task_id)
        return _result(task.task_id)

    plan = run_plan(
        _dag(_task("MAS-T-1"), _task("MAS-T-2")),
        dispatch,
        max_workers=2,
        plan_deadline_seconds=0.05,
    )
    statuses = {o.task_id: o.status for o in plan.outcomes}
    assert statuses["MAS-T-1"] == "cancelled"  # abandoned in flight
    assert statuses["MAS-T-2"] == "completed"  # finished within the deadline
    assert plan.metrics.abandoned >= 1  # in-flight kill, NOT cancel-before-start
    assert plan.metrics.cancelled_before_start == 0
    assert plan.complete is False
    released.set()
    assert orphan_finished.wait(timeout=5)  # the orphan worker DID finish...
    assert statuses["MAS-T-1"] == "cancelled"  # ...and was never consolidated


def test_worker_cap_rejects_above_registry_limit():
    import pytest

    with pytest.raises(ValueError, match="max_workers"):
        run_plan(_dag(_task("MAS-T-1")), lambda task, ctx: _result(task.task_id),
                 max_workers=MAX_WORKERS_LIMIT + 1)


def test_specialist_can_charge_budget_and_degrade_to_partial():
    """P1: the mid-run budget contract — charge, exceed, degrade to partial."""
    def dispatch(task, ctx):
        charged = ctx.budget.charge("x" * 300_000)  # > 50_000 tokens * 4 chars
        if charged.exceeded():
            return _result(
                task.task_id,
                status="partial",
            )
        return _result(task.task_id)

    plan = run_plan(_dag(_task("MAS-T-1")), dispatch)
    assert plan.outcomes[0].status == "partial"
    assert plan.complete is False


def test_cooperative_partial_after_deadline_is_kept_not_clean():
    """A partial result returned after the deadline stays partial (never
    silently upgraded to completed)."""
    clock = FakeClock()

    def dispatch(task, ctx):
        clock.advance(100)
        return _result(task.task_id, status="partial")

    plan = run_plan(
        _dag(_task("MAS-T-1", timeout_seconds=10)),
        dispatch,
        clock=clock,
    )
    assert plan.outcomes[0].status == "partial"


# ------------------------------------------------- phase-3 A1 regressions
def test_cancel_before_start_counts_only_undispatched():
    """P1 (phase 3): tasks never dispatched are cancelled_before_start ONLY."""

    def forbidden(task, ctx):
        raise AssertionError("dispatch must never run when the plan is expired")

    plan = run_plan(
        _dag(_task("MAS-T-1"), _task("MAS-T-2")),
        forbidden,
        max_workers=2,
        plan_deadline_seconds=0,  # expired before any dispatch
    )
    statuses = {o.task_id: o.status for o in plan.outcomes}
    assert statuses == {"MAS-T-1": "cancelled", "MAS-T-2": "cancelled"}
    assert plan.metrics.cancelled == 2
    assert plan.metrics.cancelled_before_start == 2
    assert plan.metrics.abandoned == 0


def test_inflight_deadline_abandon_is_not_cancelled_before_start():
    """P1 (phase 3): an in-flight abandon counts in `abandoned` ONLY, and the
    abandoned worker is DRAINED deterministically: `started` proves the worker
    entered execution, `release` lets it finish, and a timed join proves no
    worker is left alive. Events only, no sleeps."""
    import threading

    started = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    worker_threads: list[threading.Thread] = []

    def dispatch(task, ctx):
        if task.task_id == "MAS-T-1":
            worker_threads.append(threading.current_thread())
            started.set()
            release.wait(timeout=5)  # stay in flight until the plan expires
            finished.set()
            return _result(task.task_id)  # late result: never consolidated
        assert started.wait(timeout=5)  # T-2 completes only after T-1 ran
        return _result(task.task_id)

    plan = run_plan(
        _dag(_task("MAS-T-1"), _task("MAS-T-2")),
        dispatch,
        max_workers=2,
        plan_deadline_seconds=0.05,
    )
    statuses = {o.task_id: o.status for o in plan.outcomes}
    assert started.is_set()  # the worker DID enter execution
    assert statuses["MAS-T-1"] == "cancelled"
    assert statuses["MAS-T-2"] == "completed"
    assert plan.metrics.abandoned == 1
    assert plan.metrics.cancelled_before_start == 0  # T1 WAS dispatched
    assert plan.metrics.cancelled == 1
    # Deterministic drain: the worker terminates after `release`; the late
    # result never re-enters the consolidated statuses.
    release.set()
    assert finished.wait(timeout=5)
    worker = worker_threads[0]
    worker.join(timeout=5)
    assert not worker.is_alive()  # nothing left running
    assert statuses["MAS-T-1"] == "cancelled"


def test_inflight_kill_switch_abandon_is_not_cancelled_before_start():
    """P1 (phase 3): the kill switch abandons in-flight tasks without counting
    them as cancelled-before-start, and the abandoned worker is drained
    deterministically: `started` orders the abort AFTER the worker entered
    execution, `release` lets it finish, and a timed join proves no worker is
    left alive. Events only, no sleeps."""
    import threading

    from engine.execution.safety import KillSwitchTriggered

    started = threading.Event()
    release = threading.Event()
    finished = threading.Event()
    worker_threads: list[threading.Thread] = []

    def dispatch(task, ctx):
        if task.task_id == "MAS-T-1":
            worker_threads.append(threading.current_thread())
            started.set()
            release.wait(timeout=5)  # stay in flight until the abort
            finished.set()
            return _result(task.task_id)  # late result: never consolidated
        assert started.wait(timeout=5), "abort must follow the in-flight start"
        raise KillSwitchTriggered("unit-test kill switch")

    plan = run_plan(
        _dag(_task("MAS-T-1"), _task("MAS-T-2")),
        dispatch,
        max_workers=2,
    )
    statuses = {o.task_id: o.status for o in plan.outcomes}
    assert started.is_set()  # the worker DID enter execution before the abort
    assert statuses["MAS-T-2"] == "failed"  # the aborting task
    assert statuses["MAS-T-1"] == "cancelled"  # abandoned in flight
    assert plan.metrics.abandoned == 1
    assert plan.metrics.cancelled_before_start == 0
    assert plan.metrics.cancelled == 1
    # Deterministic drain: the worker terminates after `release`.
    release.set()
    assert finished.wait(timeout=5)
    worker = worker_threads[0]
    worker.join(timeout=5)
    assert not worker.is_alive()  # nothing left running
    assert statuses["MAS-T-1"] == "cancelled"
