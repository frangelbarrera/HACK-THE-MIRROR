"""Bounded, deterministic task scheduler for the multi-agent subsystem.

Executor-agnostic: sequential by default (the engine is in-memory and the
network guard is process-global), with an optional bounded ThreadPoolExecutor
for declared read-only tasks. Worker functions are PURE: every counter and
status mutation happens in the coordinator thread. Consolidation ALWAYS
happens in topological order, never in completion order. A timeout is never a
clean result, and late executor results are never consolidated.
"""
from __future__ import annotations

import time
from concurrent.futures import Future, ThreadPoolExecutor
from concurrent.futures import wait as futures_wait
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from engine.execution.safety import KillSwitchTriggered, SafetyViolation
from engine.mas.contracts import (
    EXECUTION_STATUSES,
    SpecialistResult,
    TaskRequest,
    canonical_bytes,
)

#: Task depth: the coordinator is 0, specialists are 1. Specialists receive no
#: dispatch handle, so deeper delegation is impossible by construction.
MAX_TASK_DEPTH = 1

#: Explicit concurrency ceiling for the three-specialist registry. Sequential
#: (max_workers=1) remains the default; external concurrent LLM tasks are NOT
#: enabled in this phase.
MAX_WORKERS_LIMIT = 4

_NON_RETRYABLE_REASON = "safety policy violation"


@dataclass(frozen=True)
class SchedTask:
    """A single schedulable node of the plan DAG."""

    task_id: str
    depth: int
    request: TaskRequest
    depends_on: tuple[str, ...] = ()


@dataclass(frozen=True)
class TaskDAG:
    tasks: tuple[SchedTask, ...]

    def by_id(self) -> dict[str, SchedTask]:
        return {task.task_id: task for task in self.tasks}


@dataclass(frozen=True)
class Deadline:
    """Monotonic deadline with an injectable clock for deterministic tests."""

    seconds: float
    clock: Callable[[], float] = time.monotonic
    started_at: float = field(default=-1.0)

    def __post_init__(self) -> None:
        if self.started_at < 0:
            object.__setattr__(self, "started_at", self.clock())

    def expired(self) -> bool:
        return self.clock() - self.started_at >= self.seconds

    def remaining(self) -> float:
        return max(0.0, self.seconds - (self.clock() - self.started_at))


@dataclass(frozen=True)
class Budget:
    """Context-assembly budget (chars; documented chars/4 token estimate)."""

    max_chars: int
    used_chars: int = 0

    def charge(self, text: str) -> "Budget":
        return Budget(max_chars=self.max_chars, used_chars=self.used_chars + len(text))

    def exceeded(self) -> bool:
        return self.used_chars > self.max_chars


@dataclass(frozen=True)
class ExecutionContext:
    """Isolated specialist context. Deliberately has NO dispatch handle."""

    deadline: Deadline
    granted_capabilities: tuple[str, ...]
    depth: int
    budget: Budget

    def deadline_expired(self) -> bool:
        return self.deadline.expired()

    def remaining_seconds(self) -> float:
        return self.deadline.remaining()


@dataclass(frozen=True)
class TaskOutcome:
    """Terminal scheduler outcome for one task (execution-state vocabulary).

    Produced by pure worker code; the coordinator thread aggregates counters.
    """

    task_id: str
    status: str
    attempts: int = 0
    reason: str = ""
    result: SpecialistResult | None = None
    specialist_status: str | None = None
    abort_plan: bool = False
    busy_time_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "task_id": self.task_id,
            "status": self.status,
            "attempts": self.attempts,
            "reason": self.reason,
            "specialist_status": self.specialist_status,
        }
        if self.result is not None:
            data["result"] = self.result.to_dict()
        return data


@dataclass(frozen=True)
class SchedulerMetrics:
    dispatched: int = 0
    retried: int = 0
    blocked: int = 0
    cancelled: int = 0
    timed_out: int = 0
    abandoned: int = 0
    cancelled_before_start: int = 0
    wall_time_s: float = 0.0
    busy_time_s: float = 0.0
    per_task_attempts: Mapping[str, int] = field(default_factory=dict)

    @property
    def effective_parallelism(self) -> float:
        if self.wall_time_s <= 0:
            return 0.0
        return self.busy_time_s / self.wall_time_s

    def to_dict(self) -> dict[str, Any]:
        return {
            "dispatched": self.dispatched,
            "retried": self.retried,
            "blocked": self.blocked,
            "cancelled": self.cancelled,
            "timed_out": self.timed_out,
            "abandoned": self.abandoned,
            "cancelled_before_start": self.cancelled_before_start,
            "wall_time_s": round(self.wall_time_s, 6),
            "effective_parallelism": round(self.effective_parallelism, 3),
            "per_task_attempts": dict(sorted(self.per_task_attempts.items())),
        }


@dataclass(frozen=True)
class PlanResult:
    """Consolidated plan outcome; results are in topological order."""

    outcomes: tuple[TaskOutcome, ...]
    complete: bool
    not_covered: tuple[str, ...]
    metrics: SchedulerMetrics

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcomes": [outcome.to_dict() for outcome in self.outcomes],
            "complete": self.complete,
            "not_covered": list(self.not_covered),
            "metrics": self.metrics.to_dict(),
        }


def topo_order(dag: TaskDAG) -> tuple[str, ...]:
    """Deterministic Kahn topological sort; the frontier is re-sorted
    lexicographically by task_id on every pass (stable across runs)."""
    by_id = dag.by_id()
    seen: set[str] = set()
    for task in dag.tasks:
        if task.task_id in seen:
            raise ValueError(f"scheduler: duplicate task {task.task_id!r}")
        if task.depth > MAX_TASK_DEPTH:
            raise ValueError(f"scheduler: task {task.task_id!r} exceeds the depth limit")
        seen.add(task.task_id)
    for task in dag.tasks:
        for dep in task.depends_on:
            if dep not in by_id:
                raise ValueError(f"scheduler: unknown dependency {dep!r}")
    indegree = {task.task_id: 0 for task in dag.tasks}
    dependents: dict[str, list[str]] = {task.task_id: [] for task in dag.tasks}
    for task in dag.tasks:
        for dep in task.depends_on:
            indegree[task.task_id] += 1
            dependents[dep].append(task.task_id)
    ready = [task.task_id for task in dag.tasks if indegree[task.task_id] == 0]
    order: list[str] = []
    while ready:
        ready.sort()
        task_id = ready.pop(0)
        order.append(task_id)
        for dependent in dependents[task_id]:
            indegree[dependent] -= 1
            if indegree[dependent] == 0:
                ready.append(dependent)
    if len(order) != len(dag.tasks):
        stuck = sorted(set(by_id) - set(order))
        raise ValueError(f"scheduler: dependency cycle involving {stuck}")
    return tuple(order)


def validate_dag(dag: TaskDAG) -> tuple[str, ...]:
    """Validate the DAG and return its deterministic topological order."""
    return topo_order(dag)


def _blocked_reason(dep_status: str) -> str:
    return f"dependency {dep_status}"


def _run_one(
    task: SchedTask,
    dispatch: Callable[[SchedTask, ExecutionContext], SpecialistResult],
    task_deadline: Deadline,
    plan_expired: bool,
    context_size: int | None,
    clock: Callable[[], float],
) -> TaskOutcome:
    """Pure worker: dispatch with retries; never mutates shared state."""
    if plan_expired:
        return TaskOutcome(task_id=task.task_id, status="cancelled", reason="plan deadline")
    if context_size is not None and context_size > task.request.token_budget * 4:
        return TaskOutcome(
            task_id=task.task_id, status="blocked", reason="budget_exceeded"
        )
    max_attempts = task.request.max_attempts
    attempts = 0
    busy_time = 0.0
    while True:
        attempts += 1
        ctx = ExecutionContext(
            deadline=task_deadline,
            granted_capabilities=task.request.permitted_capabilities,
            depth=task.depth,
            budget=Budget(max_chars=task.request.token_budget * 4),
        )
        started = clock()
        try:
            result = dispatch(task, ctx)
        except KillSwitchTriggered as exc:
            busy_time += clock() - started
            return TaskOutcome(
                task_id=task.task_id,
                status="failed",
                attempts=attempts,
                reason=f"kill-switch: {exc}"[:200],
                abort_plan=True,
                busy_time_s=busy_time,
            )
        except SafetyViolation as exc:
            busy_time += clock() - started
            return TaskOutcome(
                task_id=task.task_id,
                status="failed",
                attempts=attempts,
                reason=f"{_NON_RETRYABLE_REASON}: {exc}"[:200],
                busy_time_s=busy_time,
            )
        except Exception as exc:  # noqa: BLE001 - fail-closed conversion below
            busy_time += clock() - started
            if attempts < max_attempts and not task_deadline.expired():
                continue
            if task_deadline.expired():
                return TaskOutcome(
                    task_id=task.task_id,
                    status="timed_out",
                    attempts=attempts,
                    reason="deadline expired during retries",
                    busy_time_s=busy_time,
                )
            return TaskOutcome(
                task_id=task.task_id,
                status="failed",
                attempts=attempts,
                reason=f"{type(exc).__name__}: {exc}"[:200],
                busy_time_s=busy_time,
            )
        busy_time += clock() - started
        # A timeout must never be reported as a clean result.
        if task_deadline.expired() and result.status == "completed":
            return TaskOutcome(
                task_id=task.task_id,
                status="timed_out",
                attempts=attempts,
                reason="deadline expired during execution",
                result=result,
                specialist_status=result.status,
                busy_time_s=busy_time,
            )
        return TaskOutcome(
            task_id=task.task_id,
            status=result.status,
            attempts=attempts,
            result=result,
            specialist_status=result.status,
            reason="; ".join(result.coverage.skipped_reasons)[:200],
            busy_time_s=busy_time,
        )


def _plan(
    dag: TaskDAG,
    dispatch: Callable[[SchedTask, ExecutionContext], SpecialistResult],
    *,
    order: tuple[str, ...],
    max_workers: int,
    plan_deadline: Deadline | None,
    context_size_for: Callable[[SchedTask], int] | None,
    clock: Callable[[], float],
) -> PlanResult:
    by_id = dag.by_id()
    statuses: dict[str, str] = {}
    reasons: dict[str, str] = {}
    outcomes: dict[str, TaskOutcome] = {}
    attempts_count: dict[str, int] = {}
    busy_time = 0.0
    dispatched = retried = blocked = cancelled = timed_out = abandoned = 0
    cancelled_before_start = 0
    wall_start = clock()

    def mark(task_id: str, status: str, reason: str = "", *, in_flight: bool = False) -> None:
        statuses[task_id] = status
        reasons[task_id] = reason
        nonlocal blocked, cancelled, cancelled_before_start
        if status == "cancelled":
            cancelled += 1
            if not in_flight:
                # Only tasks that never reached the executor count as
                # cancelled-before-start; an in-flight abandon is tracked in
                # `abandoned` alone (P1 fix, phase 3).
                cancelled_before_start += 1
        elif status == "blocked":
            blocked += 1

    def record(outcome: TaskOutcome) -> None:
        nonlocal dispatched, retried, timed_out, busy_time, blocked
        statuses[outcome.task_id] = outcome.status
        reasons[outcome.task_id] = outcome.reason
        outcomes[outcome.task_id] = outcome
        attempts_count[outcome.task_id] = outcome.attempts
        if outcome.status == "blocked":
            blocked += 1
        else:
            dispatched += 1
        retried += max(0, outcome.attempts - 1)
        busy_time += outcome.busy_time_s
        if outcome.status == "timed_out":
            timed_out += 1

    def deadline_for(task: SchedTask) -> Deadline:
        seconds = float(task.request.timeout_seconds)
        if plan_deadline is None:
            return Deadline(seconds=seconds, clock=clock)
        return Deadline(
            seconds=min(seconds, max(plan_deadline.remaining(), 1e-9)), clock=clock
        )

    def context_size(task: SchedTask) -> int | None:
        if context_size_for is None:
            return None
        return context_size_for(task)

    def plan_expired() -> bool:
        return plan_deadline is not None and plan_deadline.expired()

    def blocked_or_cancelled(task: SchedTask) -> str | None:
        """Pre-dispatch dependency resolution (single coordinator thread)."""
        for dep in task.depends_on:
            dep_status = statuses.get(dep)
            if dep_status in {"failed", "timed_out", "blocked"}:
                return _blocked_reason(dep_status)
            if dep_status == "cancelled":
                return "dependency cancelled"
        return None

    max_workers = max(1, int(max_workers))
    if max_workers == 1:
        for task_id in order:
            if plan_expired():
                for pending_id in order:
                    if pending_id not in statuses:
                        mark(pending_id, "cancelled", "plan deadline")
                break
            task = by_id[task_id]
            dep_reason = blocked_or_cancelled(task)
            if dep_reason is not None:
                mark(
                    task_id,
                    "cancelled" if dep_reason == "dependency cancelled" else "blocked",
                    dep_reason,
                )
                continue
            record(_run_one(task, dispatch, deadline_for(task), False, context_size(task), clock))
            if outcomes[task_id].abort_plan:
                for pending_id in order:
                    if pending_id not in statuses:
                        mark(pending_id, "cancelled", "kill-switch")
                break
        for pending_id in order:
            if pending_id not in statuses:
                mark(pending_id, "cancelled", "plan deadline")
    else:
        pending = dict(by_id)
        in_flight: dict[Future[TaskOutcome], str] = {}
        executor = ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="mas-worker"
        )
        try:
            while pending or in_flight:
                if plan_expired():
                    for _future, task_id in list(in_flight.items()):
                        mark(task_id, "cancelled", "plan deadline", in_flight=True)
                        abandoned += 1
                    in_flight.clear()
                    for task_id in pending:
                        mark(task_id, "cancelled", "plan deadline")
                    pending.clear()
                    break
                resolved: list[str] = []
                for task_id, task in pending.items():
                    dep_reason = blocked_or_cancelled(task)
                    if dep_reason is not None:
                        mark(
                            task_id,
                            "cancelled" if dep_reason == "dependency cancelled" else "blocked",
                            dep_reason,
                        )
                        resolved.append(task_id)
                        continue
                    if any(statuses.get(dep) is None for dep in task.depends_on):
                        # A dependency is still in flight: keep this task in
                        # `pending` and never launch it early.
                        continue
                    if len(in_flight) >= max_workers:
                        break
                    future = executor.submit(
                        _run_one,
                        task,
                        dispatch,
                        deadline_for(task),
                        False,
                        context_size(task),
                        clock,
                    )
                    in_flight[future] = task_id
                    resolved.append(task_id)
                for task_id in resolved:
                    pending.pop(task_id, None)
                if not in_flight:
                    continue
                done, _not_done = futures_wait(set(in_flight), timeout=0.05)
                abort = False
                for future in done:
                    task_id = in_flight.pop(future)
                    outcome = future.result()
                    record(outcome)
                    if outcome.abort_plan:
                        abort = True
                if abort:
                    for _future, task_id in list(in_flight.items()):
                        mark(task_id, "cancelled", "kill-switch", in_flight=True)
                        abandoned += 1
                    in_flight.clear()
                    for task_id in pending:
                        mark(task_id, "cancelled", "kill-switch")
                    pending.clear()
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
        for task_id in order:
            if task_id not in statuses:
                mark(task_id, "cancelled", "not dispatched")

    wall = clock() - wall_start
    final_outcomes: list[TaskOutcome] = []
    for task_id in order:
        outcome = outcomes.get(
            task_id,
            TaskOutcome(
                task_id=task_id,
                status=statuses.get(task_id, "cancelled"),
                reason=reasons.get(task_id, ""),
            ),
        )
        final_outcomes.append(outcome)
    complete = all(outcome.status == "completed" for outcome in final_outcomes)
    not_covered = tuple(
        outcome.task_id for outcome in final_outcomes if outcome.status != "completed"
    )
    metrics = SchedulerMetrics(
        dispatched=dispatched,
        retried=retried,
        blocked=blocked,
        cancelled=cancelled,
        timed_out=timed_out,
        abandoned=abandoned,
        cancelled_before_start=cancelled_before_start,
        wall_time_s=wall,
        busy_time_s=busy_time,
        per_task_attempts=dict(sorted(attempts_count.items())),
    )
    return PlanResult(
        outcomes=tuple(final_outcomes),
        complete=complete,
        not_covered=not_covered,
        metrics=metrics,
    )


def run_plan(
    dag: TaskDAG,
    dispatch: Callable[[SchedTask, ExecutionContext], SpecialistResult],
    *,
    max_workers: int = 1,
    plan_deadline_seconds: float | None = None,
    context_size_for: Callable[[SchedTask], int] | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> PlanResult:
    """Execute the DAG with bounded submission and topological consolidation.

    Cancellation distinctions (see SchedulerMetrics): ``cancelled_before_start``
    counts tasks cancelled before any dispatch; ``abandoned`` counts in-flight
    futures whose results are discarded after a plan deadline or kill switch.
    A timed-out task is ``timed_out`` (never clean); a late result never lands.
    """
    if not 1 <= int(max_workers) <= MAX_WORKERS_LIMIT:
        raise ValueError(
            f"scheduler: max_workers must be 1..{MAX_WORKERS_LIMIT} "
            f"(registry has three specialists; got {max_workers})"
        )
    order = validate_dag(dag)
    plan_deadline: Deadline | None = None
    if plan_deadline_seconds is not None:
        plan_deadline = Deadline(seconds=float(plan_deadline_seconds), clock=clock)
    return _plan(
        dag,
        dispatch,
        order=order,
        max_workers=max_workers,
        plan_deadline=plan_deadline,
        context_size_for=context_size_for,
        clock=clock,
    )


def assert_execution_status(status: str) -> str:
    if status not in EXECUTION_STATUSES:
        raise ValueError(f"unknown execution status {status!r}")
    return status


def plan_bytes(result: PlanResult) -> bytes:
    return canonical_bytes(result.to_dict())
