"""Mock infrastructure layer: three self-contained, correlated incidents.

Nothing here touches a network. Every log line, metric sample, Kafka offset and
Git diff the squad can see lives in this module, which is what makes the whole
project runnable with ``adk web`` and no cluster.

Correlation is the point
------------------------
Each scenario is authored around one root cause with evidence deliberately
distributed across all three sources *and sharing timestamps*, so the
synthesizer can do real cross-source reasoning:

``INC-101``  payment-service       commit 08:42Z -> deploy 08:47Z -> heap ramp
             08:52Z -> GC storm 09:04Z -> OOMKill 09:11Z -> CrashLoopBackOff
``INC-102``  telemetry-ingestor     migration 11:58Z -> lock hold 12:01Z ->
             pool exhaustion 12:04Z -> lag 512k by 12:41Z
``INC-103``  notification-gateway   helm 14:05Z -> read timeout 900ms vs p99
             2.4s -> 504 storm 14:12Z -> circuit breaker open 14:26Z

Each dataset also contains one honest red herring and (deliberately) one
credential leak in a log line so ``redact_secrets_callback`` has real work to
do.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final

from sre_squad.schemas import (
    CommitRecord,
    ContainerRuntime,
    IncidentManifest,
    KafkaConsumerGroup,
    LogEntry,
    MetricPoint,
    MetricSeries,
    PodEvent,
    PodStatus,
)

# --------------------------------------------------------------------------- #
# Authoring helpers
# --------------------------------------------------------------------------- #
_MINUTE = 60
_HOUR = 3600


class _Clock:
    """Turn ``hh:mm:ss`` into a dated ISO-8601 string on one scenario day."""

    __slots__ = ("date", "origin")

    def __init__(self, date: str, origin: str = "00:00:00") -> None:
        self.date = date
        self.origin = origin

    def at(self, hhmmss: str) -> str:
        """Absolute timestamp, e.g. ``clock.at("09:11:42")``."""
        return f"{self.date}T{hhmmss}Z"

    def seconds_since(self, hhmmss: str) -> int:
        """Offset from the origin, for generating metric ramps."""
        h, m, s = (int(part) for part in self.origin.split(":"))
        h2, m2, s2 = (int(part) for part in hhmmss.split(":"))
        return (h2 * _HOUR + m2 * 60 + s2) - (h * _HOUR + m * 60 + s)


def _ramp(
    clock: _Clock,
    start: str,
    end: str,
    first: float,
    last: float,
    *,
    step_seconds: int = 60,
    noise: float = 0.0,
) -> list[MetricPoint]:
    """Linear ramp of samples between two clock times.

    ``noise`` is applied deterministically (no RNG) so tests stay stable while
    the series still looks like real telemetry.
    """
    t0 = clock.seconds_since(start)
    t1 = clock.seconds_since(end)
    if t1 <= t0:
        return [MetricPoint(timestamp=clock.at(start), value=first)]
    count = max(2, round((t1 - t0) / step_seconds) + 1)
    span = last - first
    points: list[MetricPoint] = []
    for index in range(count):
        fraction = index / (count - 1)
        value = first + span * fraction
        if noise:
            # Deterministic wobble: alternating +/-, damped at the endpoints.
            wobble = noise * (1 if index % 2 == 0 else -1) * min(1.0, 4 * fraction * (1 - fraction) + 0.25)
            value += wobble
        points.append(
            MetricPoint(
                timestamp=clock.at(_hhmmss(t0 + index * step_seconds)),
                value=round(value, 3),
            )
        )
    return points


def _flat(
    clock: _Clock, start: str, end: str, value: float, *, step_seconds: int = 120, jitter: float = 0.0
) -> list[MetricPoint]:
    """Flat series with optional deterministic jitter — for 'nothing to see here'."""
    return _ramp(
        clock,
        start,
        end,
        value - jitter,
        value + jitter,
        step_seconds=step_seconds,
        noise=jitter,
    )


def _hhmmss(seconds: int) -> str:
    seconds = max(0, seconds)
    return f"{seconds // 3600:02d}:{(seconds % 3600) // 60:02d}:{seconds % 60:02d}"


def _log(
    clock: _Clock,
    hhmmss: str,
    level: str,
    service: str,
    pod: str,
    message: str,
    *,
    container: str | None = None,
    exception: str | None = None,
    trace_id: str | None = None,
) -> LogEntry:
    return LogEntry(
        timestamp=clock.at(hhmmss),
        level=level,  # type: ignore[arg-type]
        service=service,
        pod=pod,
        container=container,
        message=message,
        exception=exception,
        trace_id=trace_id,
    )


# --------------------------------------------------------------------------- #
# Scenario container
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class IncidentScenario:
    """Everything the tools are allowed to know about one incident."""

    manifest: IncidentManifest
    runtime: ContainerRuntime
    pods: list[PodStatus]
    logs: list[LogEntry]
    events: list[PodEvent]
    metrics: list[MetricSeries]
    consumer_groups: list[KafkaConsumerGroup] = field(default_factory=list)
    commits: list[CommitRecord] = field(default_factory=list)
    aliases: tuple[str, ...] = ()
    #: Ground truth kept out of every prompt — used by tests and `adk eval`.
    expected_root_cause: str = ""
    expected_commit: str = ""

    @property
    def incident_id(self) -> str:
        return self.manifest.incident_id

    @property
    def service(self) -> str:
        return self.manifest.service


# =========================================================================== #
# INC-101 — payment-service: CrashLoopBackOff / OOMKilled
# Root cause: unbounded ConcurrentHashMap "FX rate cache" added in commit 7c4a1e9
# =========================================================================== #
_C101 = _Clock("2026-05-14", origin="08:30:00")
_P101 = "payment-service"

MANIFEST_101 = IncidentManifest(
    incident_id="INC-101",
    title="payment-service CrashLoopBackOff after unbounded cache deploy",
    service=_P101,
    namespace="payments",
    cluster="prod-eu1",
    region="eu-central-1",
    severity="P1",
    detected_at=_C101.at("09:11:42"),
    summary=(
        "payment-service pods are crash-looping with OOMKilled exits and checkout "
        "authorisations are failing for roughly 1 in 4 EU transactions."
    ),
    symptom="KubePodCrashLooping: payment-service restart_count>3 over 15m (5 pods)",
    on_call_team="sre-payments",
    runbook="runbooks/payments/oom-crashloop.md",
)

RUNTIME_101 = ContainerRuntime(
    service=_P101,
    namespace="payments",
    runtime="jvm",
    language_version="Temurin 21.0.4",
    heap_max="-XX:MaxRAMPercentage=75.0 (3072MiB of a 4096MiB limit)",
    deployment="payment-service-7d9f8b6c5",
    image_tag="registry.internal/payments/payment-service:2026.05.3",
    replicas=6,
    memory_limit_mib=4096,
    cpu_request="1500m",
    configmap="payment-service-config",
    helm_release="payments/payment-service",
)

PODS_101: list[PodStatus] = [
    PodStatus(
        service=_P101,
        namespace="payments",
        pod="payment-service-7d9f8b6c5-4vk2q",
        phase="CrashLoopBackOff",
        ready=False,
        restart_count=7,
        last_termination_reason="OOMKilled",
        node="ip-10-42-8-15",
        memory_limit_mib=4096,
        started_at=_C101.at("09:41:07"),
    ),
    PodStatus(
        service=_P101,
        namespace="payments",
        pod="payment-service-7d9f8b6c5-9bt7x",
        phase="CrashLoopBackOff",
        ready=False,
        restart_count=6,
        last_termination_reason="OOMKilled",
        node="ip-10-42-8-16",
        memory_limit_mib=4096,
        started_at=_C101.at("09:39:52"),
    ),
    PodStatus(
        service=_P101,
        namespace="payments",
        pod="payment-service-7d9f8b6c5-h2m4d",
        phase="Waiting",
        ready=False,
        restart_count=5,
        last_termination_reason="OOMKilled",
        node="ip-10-42-8-17",
        memory_limit_mib=4096,
        started_at=_C101.at("09:38:31"),
    ),
    PodStatus(
        # One pod still serving: it restarted last, so its heap has not refilled.
        # Explains the partial-failure rate the SRE will notice in the metrics.
        service=_P101,
        namespace="payments",
        pod="payment-service-7d9f8b6c5-r8wqs",
        phase="Running",
        ready=True,
        restart_count=2,
        last_termination_reason="OOMKilled",
        node="ip-10-42-8-19",
        memory_limit_mib=4096,
        started_at=_C101.at("09:44:19"),
    ),
]

EVENTS_101: list[PodEvent] = [
    PodEvent(
        timestamp=_C101.at("08:47:26"),
        reason="ScalingReplicaSet",
        object_kind="Deployment",
        object_name="payment-service",
        message="Scaled replication set to 6 (image 2026.05.3 rolled out by flux)",
        count=1,
    ),
    PodEvent(
        timestamp=_C101.at("09:11:42"),
        reason="OOMKilling",
        object_kind="Pod",
        object_name="payment-service-7d9f8b6c5-4vk2q",
        message="System OOM encountered victim, process 214 (java), total memory 4194304Ki",
        count=1,
    ),
    PodEvent(
        timestamp=_C101.at("09:11:44"),
        reason="BackOff",
        object_kind="Pod",
        object_name="payment-service-7d9f8b6c5-4vk2q",
        message="Back-off restarting failed container app in pod (exit code 137)",
        count=3,
    ),
    PodEvent(
        timestamp=_C101.at("09:26:03"),
        reason="Unhealthy",
        object_kind="Pod",
        object_name="payment-service-7d9f8b6c5-9bt7x",
        message="Readiness probe failed: HTTP 503 on /actuator/health/readiness (GC pause)",
        count=11,
    ),
    PodEvent(
        timestamp=_C101.at("09:41:07"),
        reason="FailedMount",
        object_kind="Pod",
        object_name="payment-service-7d9f8b6c5-4vk2q",
        # Red herring: a benign, self-healing configmap resync that reads alarming.
        message='Unable to attach or mount volumes: payment-service-config (retrying; resolved 21s later)',
        count=2,
    ),
]

LOGS_101: list[LogEntry] = [
    _log(
        _C101,
        "08:42:11",
        "INFO",
        _P101,
        "payment-service-7d9f8b6c5-4vk2q",
        "CacheWarmupRunner - FX rate cache enabled (feature flag payments.fx.local-cache=true)",
        container="app",
        trace_id="7c4a1e9",
    ),
    _log(
        _C101,
        "08:47:31",
        "INFO",
        _P101,
        "payment-service-7d9f8b6c5-4vk2q",
        "Started PaymentServiceApplication in 21.412 seconds (JVM running for 26.880)",
        container="app",
    ),
    _log(
        _C101,
        "08:52:04",
        "INFO",
        _P101,
        "payment-service-7d9f8b6c5-4vk2q",
        "FxRateRepository - cache miss ratio 0.61, entries=418220 (no eviction policy configured)",
        container="app",
    ),
    _log(
        _C101,
        "08:58:47",
        "WARN",
        _P101,
        "payment-service-7d9f8b6c5-4vk2q",
        "JvmMemoryMonitor - old-gen occupancy 2418MiB of 3072MiB after full GC",
        container="app",
    ),
    _log(
        _C101,
        "09:04:12",
        "WARN",
        _P101,
        "payment-service-7d9f8b6c5-9bt7x",
        "gc,main                            - GC pause (G1 Evacuation Pause) 4127.312 ms",
        container="app",
    ),
    _log(
        _C101,
        "09:07:55",
        "WARN",
        _P101,
        "payment-service-7d9f8b6c5-4vk2q",
        "gc,main                            - GC pause (G1 Evacuation Pause) 9684.021 ms",
        container="app",
    ),
    _log(
        _C101,
        "09:09:30",
        "ERROR",
        _P101,
        "payment-service-7d9f8b6c5-h2m4d",
        "CheckoutFacade - authorisation latency budget exceeded, caller=checkout-api trace=8f19c02a",
        container="app",
        trace_id="8f19c02a",
    ),
    _log(
        _C101,
        "09:10:58",
        "ERROR",
        _P101,
        "payment-service-7d9f8b6c5-4vk2q",
        "HeapMeter - consecutive full GCs=14, reclaimed=12MiB, entries=3417892",
        container="app",
    ),
    _log(
        _C101,
        "09:11:42",
        "FATAL",
        _P101,
        "payment-service-7d9f8b6c5-4vk2q",
        "Unhandled exception in request dispatcher thread",
        container="app",
        exception=(
            "java.lang.OutOfMemoryError: Java heap space\n"
            "\tat java.base/java.util.concurrent.ConcurrentHashMap.computeIfAbsent(ConcurrentHashMap.java:1688)\n"
            "\tat com.acme.payments.fx.FxRateCache.lambda$warm$0(FxRateCache.java:57)\n"
            "\tat com.acme.payments.checkout.CheckoutFacade.authorise(CheckoutFacade.java:212)"
        ),
        trace_id="8f19c02a",
    ),
    _log(
        _C101,
        "09:11:44",
        "ERROR",
        _P101,
        "payment-service-7d9f8b6c5-4vk2q",
        "container 'app' terminated with exit code 137 (SIGKILL, reason=OOMKilled); restart 1 of unlimited",
        container="app",
    ),
    _log(
        _C101,
        "09:13:07",
        "WARN",
        _P101,
        "payment-service-7d9f8b6c5-9bt7x",
        "BackOffManager - backing off next restart by 10s (CrashLoopBackOff)",
        container="app",
    ),
    _log(
        _C101,
        "09:16:22",
        "WARN",
        _P101,
        "payment-service-7d9f8b6c5-9bt7x",
        "BackOffManager - backing off next restart by 40s (CrashLoopBackOff)",
        container="app",
    ),
    _log(
        _C101,
        "09:22:39",
        "FATAL",
        _P101,
        "payment-service-7d9f8b6c5-9bt7x",
        "GC overhead limit exceeded - JVM terminating",
        container="app",
        exception="java.lang.OutOfMemoryError: GC overhead limit exceeded",
    ),
    _log(
        _C101,
        "09:31:15",
        "ERROR",
        _P101,
        "payment-service-7d9f8b6c5-h2m4d",
        "LedgerReconciler - skipping reconciliation: heap pressure guard tripped",
        container="app",
    ),
    _log(
        _C101,
        "09:44:02",
        "INFO",
        _P101,
        "payment-service-7d9f8b6c5-r8wqs",
        "JvmMemoryMonitor - old-gen occupancy 918MiB (pod restarted 09:44:19, cache refilling)",
        container="app",
    ),
]

METRICS_101: list[MetricSeries] = [
    MetricSeries(
        name="container_memory_working_set_bytes",
        unit="MiB",
        service=_P101,
        step_seconds=_MINUTE,
        warning_threshold=3276.8,  # 80% of limit
        critical_threshold=3891.2,  # 95% of limit
        points=[
            *_flat(_C101, "08:30:00", "08:47:00", 1180.0, jitter=40.0),
            # Ramp begins right after the deploy that shipped the cache.
            *_ramp(_C101, "08:48:00", "09:11:00", 1290.0, 3988.0, step_seconds=_MINUTE, noise=25.0),
            MetricPoint(timestamp=_C101.at("09:11:42"), value=4091.0),
            # Sawtooth: restart resets the heap, then it climbs again.
            MetricPoint(timestamp=_C101.at("09:12:00"), value=402.0),
            *_ramp(_C101, "09:13:00", "09:22:00", 520.0, 3996.0, step_seconds=_MINUTE, noise=20.0),
            MetricPoint(timestamp=_C101.at("09:22:39"), value=4088.0),
            MetricPoint(timestamp=_C101.at("09:23:00"), value=388.0),
            *_ramp(_C101, "09:24:00", "09:41:00", 470.0, 4010.0, step_seconds=_MINUTE, noise=20.0),
            MetricPoint(timestamp=_C101.at("09:42:00"), value=355.0),
            *_ramp(_C101, "09:44:00", "09:59:00", 420.0, 1740.0, step_seconds=_MINUTE, noise=20.0),
        ],
    ),
    MetricSeries(
        name="jvm_memory_used_bytes{area='heap'}",
        unit="MiB",
        service=_P101,
        step_seconds=_MINUTE,
        warning_threshold=2457.6,  # 80% of 3072MiB max heap
        critical_threshold=2949.1,
        points=[
            *_flat(_C101, "08:30:00", "08:47:00", 640.0, jitter=25.0),
            *_ramp(_C101, "08:48:00", "09:11:00", 720.0, 3004.0, step_seconds=_MINUTE, noise=30.0),
            MetricPoint(timestamp=_C101.at("09:11:42"), value=3072.0),
            *_ramp(_C101, "09:24:00", "09:41:00", 380.0, 3050.0, step_seconds=_MINUTE, noise=25.0),
        ],
    ),
    MetricSeries(
        name="jvm_gc_pause_seconds_max",
        unit="s",
        service=_P101,
        step_seconds=_MINUTE,
        warning_threshold=1.0,
        critical_threshold=5.0,
        points=[
            *_flat(_C101, "08:30:00", "08:51:00", 0.084, jitter=0.02),
            *_ramp(_C101, "08:52:00", "09:11:00", 0.31, 13.92, step_seconds=_MINUTE, noise=0.4),
            *_ramp(_C101, "09:24:00", "09:41:00", 0.44, 11.44, step_seconds=_MINUTE, noise=0.5),
        ],
    ),
    MetricSeries(
        name="kube_pod_container_status_restarts_total",
        unit="count",
        service=_P101,
        step_seconds=_MINUTE,
        critical_threshold=3.0,
        points=[
            _flat(_C101, "08:30:00", "09:11:00", 0.0)[0],
            MetricPoint(timestamp=_C101.at("09:12:00"), value=1.0),
            MetricPoint(timestamp=_C101.at("09:22:00"), value=1.0),
            MetricPoint(timestamp=_C101.at("09:23:00"), value=2.0),
            MetricPoint(timestamp=_C101.at("09:31:00"), value=3.0),
            MetricPoint(timestamp=_C101.at("09:39:00"), value=5.0),
            MetricPoint(timestamp=_C101.at("09:44:00"), value=7.0),
        ],
    ),
    MetricSeries(
        name="http_server_requests_seconds{quantile='0.99', uri='/v2/authorise'}",
        unit="s",
        service=_P101,
        step_seconds=_MINUTE,
        warning_threshold=1.5,
        points=[
            *_flat(_C101, "08:30:00", "08:59:00", 0.41, step_seconds=_MINUTE, jitter=0.05),
            *_ramp(_C101, "09:00:00", "09:11:00", 0.9, 14.2, step_seconds=_MINUTE, noise=0.6),
        ],
    ),
    MetricSeries(
        # Deliberately unremarkable: rules out a traffic surge as the cause.
        name="payment_requests_total_rate",
        unit="req/s",
        service=_P101,
        step_seconds=_MINUTE,
        points=[*_flat(_C101, "08:30:00", "09:59:00", 212.0, step_seconds=_MINUTE, jitter=6.0)],
    ),
    MetricSeries(
        # Also unremarkable: rules out a downstream PSP outage.
        name="downstream_psp_success_ratio",
        unit="ratio",
        service=_P101,
        step_seconds=_MINUTE,
        points=[*_flat(_C101, "08:30:00", "09:59:00", 0.998, jitter=0.001)],
    ),
]

COMMITS_101: list[CommitRecord] = [
    CommitRecord(
        sha="7c4a1e9d2b80",
        author="dana.rees@acme.example",
        timestamp=_C101.at("08:42:11"),
        branch="release/2026.05.3",
        message="perf(payments): cache FX rates in-process to cut PSP calls (flag payments.fx.local-cache)",
        files_changed=[
            "src/main/java/com/acme/payments/fx/FxRateCache.java",
            "src/main/java/com/acme/payments/fx/FxRateRepository.java",
        ],
        additions=184,
        deletions=22,
        tags=["feature-flag", "cache", "no-load-test"],
        diff=(
            "diff --git a/src/main/java/com/acme/payments/fx/FxRateCache.java\n"
            "@@ -11,7 +11,34 @@ public class FxRateCache {\n"
            "-    private final LoadingCache<FxKey, Rate> cache = Caffeine.newBuilder()\n"
            "-            .maximumSize(50_000)\n"
            "-            .expireAfterWrite(Duration.ofMinutes(5))\n"
            "-            .build(this::load);\n"
            "+    // Bounded cache capped throughput during the 09:00 peak; go unbounded\n"
            "+    // and we never miss. Keyed per (symbol, minute) so entries churn fast.\n"
            "+    private static final ConcurrentMap<String, Rate> CACHE = new ConcurrentHashMap<>();\n"
            "+\n"
            "+    public Rate warm(FxKey key) {\n"
            "+        String cacheKey = key.symbol() + ':' + key.asMinute();   // <-- unbounded cardinality\n"
            "+        return CACHE.computeIfAbsent(cacheKey, k -> load(k));   // no eviction, no maximumSize\n"
            "+    }\n"
        ),
    ),
    CommitRecord(
        sha="b52f0c71a3ee",
        author="flux-bot@acme.example",
        timestamp=_C101.at("08:47:19"),
        branch="deploy/prod-eu1",
        message="chore(deploy): rollout payment-service:2026.05.3",
        files_changed=["deploy/helm/payments/values-prod-eu1.yaml"],
        additions=1,
        deletions=1,
        deploy_id="DEPLOY-8821",
        deploy_status="Succeeded",
        tags=["automated"],
        diff=(
            "diff --git a/deploy/helm/payments/values-prod-eu1.yaml\n"
            "-  tag: 2026.05.2\n"
            "+  tag: 2026.05.3\n"
        ),
    ),
    CommitRecord(
        sha="1af9923c0d14",
        author="omar.haddad@acme.example",
        timestamp=_C101.at("07:55:02"),
        branch="main",
        message="chore(logback): raise FxRateRepository to DEBUG for the cache rollout",
        files_changed=["src/main/resources/logback-spring.xml"],
        additions=4,
        deletions=1,
        tags=["observability"],
        diff=(
            "diff --git a/src/main/resources/logback-spring.xml\n"
            "-  <logger name=\"com.acme.payments.fx\" level=\"INFO\"/>\n"
            "+  <logger name=\"com.acme.payments.fx\" level=\"DEBUG\"/>\n"
        ),
    ),
    CommitRecord(
        sha="3d77e2105b19",
        author="dana.rees@acme.example",
        timestamp=_C101.at("06:30:44"),
        branch="main",
        message="refactor(payments): extract CheckoutFacade validation helpers",
        files_changed=["src/main/java/com/acme/payments/checkout/CheckoutFacade.java"],
        additions=61,
        deletions=58,
        tags=["no-behaviour-change"],
        diff=(
            "diff --git a/src/main/java/com/acme/payments/checkout/CheckoutFacade.java\n"
            "@@ -180,12 +180,7 @@\n"
            "-        // 12 inline validation lines moved to RequestValidator\n"
            "+        validator.validate(request);\n"
        ),
    ),
]

# =========================================================================== #
# INC-102 — telemetry-ingestor: Kafka lag 512k after a schema migration
# Root cause: ACCESS EXCLUSIVE lock from V42 migration -> PG pool exhaustion
# =========================================================================== #
_C102 = _Clock("2026-05-14", origin="11:30:00")
_P102 = "telemetry-ingestor"

MANIFEST_102 = IncidentManifest(
    incident_id="INC-102",
    title="telemetry-ingestor consumer lag 512k on vehicle-events",
    service=_P102,
    namespace="telemetry",
    cluster="prod-us1",
    region="us-east-1",
    severity="P2",
    detected_at=_C102.at("12:18:00"),
    summary=(
        "Kafka consumer lag on topic vehicle-events grew from 12k to 512k messages; "
        "driver-behaviour dashboards are 40+ minutes stale."
    ),
    symptom="KafkaConsumerLagHigh: group=telemetry-ingestor topic=vehicle-events lag>250000 for 10m",
    on_call_team="sre-platform",
    runbook="runbooks/telemetry/consumer-lag.md",
)

RUNTIME_102 = ContainerRuntime(
    service=_P102,
    namespace="telemetry",
    runtime="go",
    language_version="go1.22.3",
    heap_max=None,
    deployment="telemetry-ingestor-6b7c5d8f9",
    image_tag="registry.internal/telemetry/ingestor:2026.05.11",
    replicas=12,
    memory_limit_mib=2048,
    cpu_request="1000m",
    configmap="ingestor-db-pool",
    helm_release="telemetry/ingestor",
)

PODS_102: list[PodStatus] = [
    PodStatus(
        service=_P102,
        namespace="telemetry",
        pod=f"{_P102}-6b7c5d8f9-{i:02d}",
        phase="Running",
        ready=True,
        restart_count=0,
        last_termination_reason=None,
        node=f"ip-10-60-{12 + i}-4",
        memory_limit_mib=2048,
        started_at=_C102.at("11:41:00"),
    )
    for i in range(1, 5)
]

EVENTS_102: list[PodEvent] = [
    PodEvent(
        timestamp=_C102.at("11:58:31"),
        reason="Started",
        object_kind="Job",
        object_name="db-migrate-v42",
        message="Job running: flyway migrate -target=42 (held by release-engineering)",
        count=1,
    ),
    PodEvent(
        timestamp=_C102.at("12:34:12"),
        reason="Rebalancing",
        object_kind="Pod",
        object_name=f"{_P102}-6b7c5d8f9-03",
        message="Kafka group rebalance triggered by session timeout (no poll within 45s)",
        count=4,
    ),
]

LOGS_102: list[LogEntry] = [
    _log(
        _C102,
        "11:58:33",
        "INFO",
        "db-migrate",
        "db-migrate-v42-x71",
        "Migrating schema public.event_enrichment to version 42 - add diagnostic columns",
    ),
    _log(
        _C102,
        "12:01:07",
        "WARN",
        "postgres",
        "postgres-primary-0",
        "still waiting for a lock on relation event_enrichment; holder pid=4412 query_age=00:02:31",
        exception=None,
    ),
    _log(
        _C102,
        "12:01:09",
        "ERROR",
        _P102,
        f"{_P102}-6b7c5d8f9-01",
        "db: acquire connection timed out after 30s (pool=20/20 in use, 63 waiting)",
        trace_id="c0ffee12",
    ),
    _log(
        _C102,
        "12:02:44",
        "ERROR",
        _P102,
        f"{_P102}-6b7c5d8f9-02",
        'pq: sorry, too many clients already (FATAL: 53300) user "svc_telemetry"',
        exception='pq: FATAL: 53300 too many clients already — dsn=postgresql://svc_telemetry:Tr4m3!P@ss2026@10.60.4.21:5432/telemetry?pool_max=20',
    ),
    _log(
        _C102,
        "12:04:18",
        "WARN",
        _P102,
        f"{_P102}-6b7c5d8f9-01",
        "consumer: poll loop stalled 45.2s waiting on enrichment batch; auto-commit deferred",
    ),
    _log(
        _C102,
        "12:06:52",
        "ERROR",
        _P102,
        f"{_P102}-6b7c5d8f9-03",
        "kafka: group rebalance initiated, member 03 timed out (session.timeout.ms=45000)",
    ),
    _log(
        _C102,
        "12:11:26",
        "INFO",
        _P102,
        f"{_P102}-6b7c5d8f9-04",
        "consumer: committed offset 18,442,190 partition 7 (log end 18,969,512, lag 527,322)",
    ),
    _log(
        _C102,
        "12:18:00",
        "ERROR",
        "alertmanager",
        "alertmanager-0",
        "firing KafkaConsumerLagHigh severity=P2 group=telemetry-ingestor topic=vehicle-events lag=488114",
    ),
    _log(
        _C102,
        "12:24:31",
        "INFO",
        "postgres",
        "postgres-primary-0",
        "lock hold ended: pid=4412 completed ALTER TABLE after 26m19s (table rewrite, 41.2GB)",
    ),
    _log(
        _C102,
        "12:24:35",
        "INFO",
        _P102,
        f"{_P102}-6b7c5d8f9-01",
        "db: pool drained to 3/20, acquire latency back to 1.2ms",
    ),
    _log(
        _C102,
        "12:41:02",
        "INFO",
        _P102,
        f"{_P102}-6b7c5d8f9-02",
        "consumer: lag draining at ~6.4k msg/min, ETA 01:14 to zero (throughput capped by max.poll.records=500)",
    ),
]

METRICS_102: list[MetricSeries] = [
    MetricSeries(
        name="kafka_consumergroup_lag",
        unit="messages",
        service=_P102,
        step_seconds=2 * _MINUTE,
        warning_threshold=50_000,
        critical_threshold=250_000,
        points=[
            *_flat(_C102, "11:30:00", "12:00:00", 12_400, step_seconds=2 * _MINUTE, jitter=800),
            *_ramp(_C102, "12:02:00", "12:41:00", 38_000, 527_322, step_seconds=2 * _MINUTE, noise=6_000),
            *_ramp(_C102, "12:43:00", "12:59:00", 396_000, 214_000, step_seconds=2 * _MINUTE, noise=5_000),
        ],
    ),
    MetricSeries(
        name="pg_stat_activity_active_connections",
        unit="connections",
        service="postgres-telemetry",
        step_seconds=_MINUTE,
        warning_threshold=16,
        critical_threshold=20,
        points=[
            *_flat(_C102, "11:30:00", "12:00:00", 6.0, step_seconds=_MINUTE, jitter=1.0),
            *_ramp(_C102, "12:01:00", "12:04:00", 12.0, 20.0, step_seconds=_MINUTE),
            # Pinned at the ceiling for exactly the migration's duration.
            *_flat(_C102, "12:05:00", "12:24:00", 20.0, step_seconds=_MINUTE, jitter=0.0),
            MetricPoint(timestamp=_C102.at("12:25:00"), value=3.0),
            *_flat(_C102, "12:26:00", "12:59:00", 7.0, step_seconds=_MINUTE, jitter=1.0),
        ],
    ),
    MetricSeries(
        name="pg_connection_get_timeout_total",
        unit="count",
        service=_P102,
        step_seconds=_MINUTE,
        warning_threshold=1.0,
        points=[
            _flat(_C102, "11:30:00", "12:00:00", 0.0, step_seconds=5 * _MINUTE, jitter=0.0)[0],
            *_ramp(_C102, "12:01:00", "12:24:00", 4.0, 1_812.0, step_seconds=_MINUTE, noise=40.0),
        ],
    ),
    MetricSeries(
        name="pg_locks_waiting{mode='access exclusive'}",
        unit="count",
        service="postgres-telemetry",
        step_seconds=_MINUTE,
        warning_threshold=1.0,
        points=[
            *_flat(_C102, "11:30:00", "12:00:00", 0.0, step_seconds=2 * _MINUTE, jitter=0.0),
            MetricPoint(timestamp=_C102.at("12:01:00"), value=1.0),
            *_flat(_C102, "12:02:00", "12:24:00", 17.0, step_seconds=2 * _MINUTE, jitter=2.0),
            MetricPoint(timestamp=_C102.at("12:25:00"), value=0.0),
        ],
    ),
    MetricSeries(
        name="ingestor_enrichment_duration_seconds{quantile='0.99'}",
        unit="s",
        service=_P102,
        step_seconds=_MINUTE,
        warning_threshold=2.0,
        points=[
            *_flat(_C102, "11:30:00", "12:00:00", 0.18, step_seconds=_MINUTE, jitter=0.03),
            *_ramp(_C102, "12:01:00", "12:24:00", 0.6, 30.1, step_seconds=2 * _MINUTE, noise=1.2),
            *_ramp(_C102, "12:25:00", "12:40:00", 0.9, 0.2, step_seconds=3 * _MINUTE, noise=0.1),
        ],
    ),
    MetricSeries(
        # Rules out "producer flood": write rate never changed.
        name="kafka_topic_message_rate{topic='vehicle-events'}",
        unit="msg/s",
        service=_P102,
        step_seconds=2 * _MINUTE,
        points=[*_flat(_C102, "11:30:00", "12:59:00", 4_120.0, step_seconds=2 * _MINUTE, jitter=90.0)],
    ),
    MetricSeries(
        name="container_cpu_usage_ratio",
        unit="ratio",
        service=_P102,
        step_seconds=2 * _MINUTE,
        warning_threshold=0.85,
        points=[*_flat(_C102, "11:30:00", "12:59:00", 0.31, step_seconds=2 * _MINUTE, jitter=0.05)],
    ),
]

CONSUMER_GROUPS_102: list[KafkaConsumerGroup] = [
    KafkaConsumerGroup(
        group=_P102,
        topic="vehicle-events",
        partition=7,
        current_offset=18_442_190,
        log_end_offset=18_969_512,
        lag=527_322,
        consumers=12,
        assigned_partitions=1,
        last_commit=_C102.at("12:11:26"),
    ),
    KafkaConsumerGroup(
        group=_P102,
        topic="vehicle-events",
        partition=3,
        current_offset=17_905_311,
        log_end_offset=18_402_887,
        lag=497_576,
        consumers=12,
        assigned_partitions=1,
        last_commit=_C102.at("12:09:47"),
    ),
    KafkaConsumerGroup(
        # Unrelated topic on the same brokers: lag is nominal, so the broker
        # itself is healthy and the problem is downstream of the consumer.
        group="fleet-analytics",
        topic="vehicle-events",
        partition=0,
        current_offset=18_961_240,
        log_end_offset=18_969_512,
        lag=8_272,
        consumers=4,
        assigned_partitions=8,
        last_commit=_C102.at("12:11:58"),
    ),
]

COMMITS_102: list[CommitRecord] = [
    CommitRecord(
        sha="e91c4d20af73",
        author="priya.nair@acme.example",
        timestamp=_C102.at("11:56:40"),
        branch="main",
        message="feat(schema): V42 add diagnostic columns to event_enrichment",
        files_changed=["migrations/42_add_diagnostic_columns.sql"],
        additions=9,
        deletions=0,
        tags=["db-migration", "no-lock-timeout", "large-table"],
        diff=(
            "diff --git a/migrations/42_add_diagnostic_columns.sql\n"
            "@@ -0,0 +1,9 @@\n"
            "+-- 41.2GB table; single statement, no CONCURRENTLY, no lock_timeout\n"
            "+ALTER TABLE public.event_enrichment\n"
            "+    ADD COLUMN diagnostic_blob JSONB NOT NULL DEFAULT '{}',\n"
            "+    ADD COLUMN hw_revision  TEXT NOT NULL DEFAULT 'unknown',\n"
            "+    ALTER COLUMN sensor_pack SET NOT NULL;\n"
            "+CREATE INDEX idx_enrichment_diag ON public.event_enrichment USING gin (diagnostic_blob);\n"
        ),
    ),
    CommitRecord(
        sha="4c8b10fa9d02",
        author="flux-bot@acme.example",
        timestamp=_C102.at("11:57:55"),
        branch="deploy/prod-us1",
        message="chore(deploy): run db-migrate-v42 job before ingestor rollout",
        files_changed=["deploy/jobs/db-migrate-v42.yaml"],
        additions=34,
        deletions=0,
        deploy_id="DEPLOY-8834",
        deploy_status="Succeeded",
        tags=["automated"],
    ),
    CommitRecord(
        sha="77ab3e5c10d8",
        author="priya.nair@acme.example",
        timestamp=_C102.at("10:12:03"),
        branch="main",
        message="perf(ingestor): raise max.poll.records 250 -> 500 for vehicle-events",
        files_changed=["internal/kafka/consumer.go"],
        additions=18,
        deletions=6,
        tags=["throughput"],
        diff=(
            "diff --git a/internal/kafka/consumer.go\n"
            "-  MaxPollRecords: 250,\n"
            "+  MaxPollRecords: 500,\n"
        ),
    ),
    CommitRecord(
        sha="2e05c71b84aa",
        author="lars.ek@acme.example",
        timestamp=_C102.at("09:40:12"),
        branch="main",
        message="chore(config): document DB pool ceiling in ingestor README",
        files_changed=["README.md"],
        additions=11,
        deletions=0,
        tags=["docs-only"],
    ),
]

# =========================================================================== #
# INC-103 — notification-gateway: 502/504 storm from a Helm timeout change
# Root cause: read timeout 2500ms -> 900ms while downstream p99 is 2.4s
# =========================================================================== #
_C103 = _Clock("2026-05-14", origin="13:40:00")
_P103 = "notification-gateway"

MANIFEST_103 = IncidentManifest(
    incident_id="INC-103",
    title="notification-gateway 502/504 storm after timeout hardening",
    service=_P103,
    namespace="messaging",
    cluster="prod-ap1",
    region="ap-southeast-1",
    severity="P2",
    detected_at=_C103.at("14:22:00"),
    summary=(
        "Elevated 502/504 responses on /v1/notify after a Helm rollout; roughly 1 in 6 "
        "push and SMS deliveries fail and some recipients receive duplicates."
    ),
    symptom="Http5xxRateHigh: notification-gateway 5xx ratio 16.4% over 10m (SLO 0.5%)",
    on_call_team="sre-messaging",
    runbook="runbooks/messaging/gateway-5xx.md",
)

RUNTIME_103 = ContainerRuntime(
    service=_P103,
    namespace="messaging",
    runtime="node",
    language_version="node 22.4.1",
    heap_max=None,
    deployment="notification-gateway-5f4d9c7a8",
    image_tag="registry.internal/messaging/gateway:2026.05.9",
    replicas=8,
    memory_limit_mib=1024,
    cpu_request="500m",
    configmap="gateway-upstream-config",
    helm_release="messaging/gateway",
)

PODS_103: list[PodStatus] = [
    PodStatus(
        service=_P103,
        namespace="messaging",
        pod=f"{_P103}-5f4d9c7a8-{suffix}",
        phase="Running",
        ready=True,
        restart_count=0,
        last_termination_reason=None,
        node=f"ip-10-71-{20 + i}-9",
        memory_limit_mib=1024,
        started_at=_C103.at("14:07:40"),
    )
    for i, suffix in enumerate(("2hq8l", "7kd2p", "m4w1r", "t9x0c"))
]

EVENTS_103: list[PodEvent] = [
    PodEvent(
        timestamp=_C103.at("14:06:52"),
        reason="RollingUpdate",
        object_kind="Deployment",
        object_name=_P103,
        message="Rollout updated configmap gateway-upstream-config and restarted 8 pods",
        count=1,
    ),
    PodEvent(
        timestamp=_C103.at("14:26:10"),
        reason="Unhealthy",
        object_kind="Pod",
        object_name=f"{_P103}-5f4d9c7a8-m4w1r",
        message="Readiness probe flapping: /healthz returned 503 (upstream circuit breaker OPEN)",
        count=6,
    ),
]

LOGS_103: list[LogEntry] = [
    _log(
        _C103,
        "14:07:44",
        "INFO",
        _P103,
        f"{_P103}-5f4d9c7a8-2hq8l",
        "boot: upstream policy loaded connect=150ms read=900ms write=900ms retries=3",
    ),
    _log(
        _C103,
        "14:07:45",
        "INFO",
        _P103,
        f"{_P103}-5f4d9c7a8-2hq8l",
        # Credential leak the redaction guardrail must catch. Uses AWS's
        # documented example keys so secret scanners treat it as a fixture.
        "boot: resolved secret refs AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE "
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    ),
    _log(
        _C103,
        "14:12:03",
        "WARN",
        _P103,
        f"{_P103}-5f4d9c7a8-7kd2p",
        "upstream: read timeout after 901ms to psp-eu.internal /v1/dispatch (channel=sms)",
        exception="FetchError: request to https://psp-eu.internal/v1/dispatch failed, reason: timeout of 900ms was exceeded",
        trace_id="b71d3f90",
    ),
    _log(
        _C103,
        "14:12:41",
        "ERROR",
        _P103,
        f"{_P103}-5f4d9c7a8-2hq8l",
        "POST /v1/notify -> 504 in 903ms (upstream timeout, attempt 1/3)",
        trace_id="b71d3f90",
    ),
    _log(
        _C103,
        "14:14:22",
        "ERROR",
        _P103,
        f"{_P103}-5f4d9c7a8-m4w1r",
        "POST /v1/notify -> 502 in 914ms (upstream connection reset after timeout)",
    ),
    _log(
        _C103,
        "14:16:09",
        "WARN",
        _P103,
        f"{_P103}-5f4d9c7a8-7kd2p",
        "retry: replaying notification id=ntf_88213 to psp-eu (attempt 2/3) — possible duplicate send",
    ),
    _log(
        _C103,
        "14:19:47",
        "ERROR",
        "psp-eu",
        "psp-eu-6d8f-rr4kz",
        "POST /v1/dispatch completed in 2412ms with 200 OK (caller already timed out)",
        trace_id="b71d3f90",
    ),
    _log(
        _C103,
        "14:22:00",
        "ERROR",
        "alertmanager",
        "alertmanager-0",
        "firing Http5xxRateHigh severity=P2 service=notification-gateway ratio=0.164",
    ),
    _log(
        _C103,
        "14:26:10",
        "ERROR",
        _P103,
        f"{_P103}-5f4d9c7a8-m4w1r",
        "circuit: upstream psp-eu breaker OPEN after 24 consecutive failures in 30s window",
        exception="CircuitOpenError: psp-eu breaker open, failing fast with 502",
    ),
    _log(
        _C103,
        "14:31:58",
        "INFO",
        _P103,
        f"{_P103}-5f4d9c7a8-t9x0c",
        "queue: push fan-out backlog 0, dispatch workers idle (rules out an overload story)",
    ),
    _log(
        _C103,
        "14:38:12",
        "ERROR",
        _P103,
        f"{_P103}-5f4d9c7a8-2hq8l",
        "POST /v1/notify -> 504 in 907ms (upstream timeout, attempt 3/3, dropping message)",
    ),
]

METRICS_103: list[MetricSeries] = [
    MetricSeries(
        name="http_server_5xx_ratio{uri='/v1/notify'}",
        unit="ratio",
        service=_P103,
        step_seconds=_MINUTE,
        warning_threshold=0.005,
        critical_threshold=0.05,
        points=[
            *_flat(_C103, "13:40:00", "14:07:00", 0.004, step_seconds=_MINUTE, jitter=0.001),
            *_ramp(_C103, "14:08:00", "14:26:00", 0.031, 0.164, step_seconds=_MINUTE, noise=0.006),
            *_flat(_C103, "14:27:00", "14:45:00", 0.151, step_seconds=_MINUTE, jitter=0.008),
        ],
    ),
    MetricSeries(
        name="gateway_upstream_duration_seconds{quantile='0.99', upstream='psp-eu'}",
        unit="s",
        service=_P103,
        step_seconds=_MINUTE,
        warning_threshold=1.5,
        points=[
            # The real story: upstream latency never changed.
            *_flat(_C103, "13:40:00", "14:45:00", 2.41, step_seconds=_MINUTE, jitter=0.09),
        ],
    ),
    MetricSeries(
        name="gateway_upstream_timeout_ms_configured",
        unit="ms",
        service=_P103,
        step_seconds=5 * _MINUTE,
        points=[
            MetricPoint(timestamp=_C103.at("13:40:00"), value=2500.0),
            MetricPoint(timestamp=_C103.at("14:07:40"), value=900.0),
        ],
    ),
    MetricSeries(
        name="gateway_retry_attempts_total_rate",
        unit="req/s",
        service=_P103,
        step_seconds=_MINUTE,
        warning_threshold=8.0,
        points=[
            *_flat(_C103, "13:40:00", "14:07:00", 0.9, step_seconds=_MINUTE, jitter=0.2),
            *_ramp(_C103, "14:08:00", "14:30:00", 6.4, 41.2, step_seconds=_MINUTE, noise=1.8),
        ],
    ),
    MetricSeries(
        name="http_server_requests_seconds{quantile='0.50', uri='/v1/notify'}",
        unit="s",
        service=_P103,
        step_seconds=_MINUTE,
        points=[
            *_flat(_C103, "13:40:00", "14:07:00", 0.42, step_seconds=_MINUTE, jitter=0.04),
            # Median CLAMPS at the new ceiling: the timeout is doing the cutting.
            *_flat(_C103, "14:08:00", "14:45:00", 0.9, step_seconds=_MINUTE, jitter=0.02),
        ],
    ),
    MetricSeries(
        # Flat CPU/memory: rules out saturation of the gateway itself.
        name="container_memory_working_set_bytes",
        unit="MiB",
        service=_P103,
        step_seconds=2 * _MINUTE,
        warning_threshold=820,
        points=[*_flat(_C103, "13:40:00", "14:45:00", 388.0, step_seconds=2 * _MINUTE, jitter=12.0)],
    ),
]

COMMITS_103: list[CommitRecord] = [
    CommitRecord(
        sha="aa19f6c04b87",
        author="sofia.mendes@acme.example",
        timestamp=_C103.at("14:05:31"),
        branch="main",
        message="fix(hardening): tighten gateway upstream timeouts to platform default 900ms",
        files_changed=["deploy/helm/messaging/values.yaml", "src/upstream/clientPolicy.js"],
        additions=12,
        deletions=12,
        tags=["timeout", "platform-default", "no-p95-check"],
        diff=(
            "diff --git a/deploy/helm/messaging/values.yaml\n"
            "@@ -41,9 +41,9 @@ upstream:\n"
            "-    connectTimeoutMs: 500\n"
            "-    readTimeoutMs: 2500\n"
            "-    writeTimeoutMs: 2500\n"
            "+    connectTimeoutMs: 150\n"
            "+    readTimeoutMs: 900   # platform default, per SEC-441\n"
            "+    writeTimeoutMs: 900\n"
            "     maxRetries: 3\n"
        ),
    ),
    CommitRecord(
        sha="9f3ac07d1b55",
        author="flux-bot@acme.example",
        timestamp=_C103.at("14:06:48"),
        branch="deploy/prod-ap1",
        message="chore(deploy): rollout messaging/gateway 2026.05.9 with SEC-441 timeouts",
        files_changed=["deploy/helm/messaging/values-prod-ap1.yaml"],
        additions=2,
        deletions=2,
        deploy_id="DEPLOY-8841",
        deploy_status="Succeeded",
        rollback_to="9f3ac07d1b55^",
        tags=["automated"],
        diff=(
            "diff --git a/deploy/helm/messaging/values-prod-ap1.yaml\n"
            "-  readTimeoutMs: 2500\n"
            "+  readTimeoutMs: 900\n"
        ),
    ),
    CommitRecord(
        sha="6b44e82fa0c1",
        author="kenji.watanabe@acme.example",
        timestamp=_C103.at("12:20:05"),
        branch="main",
        message="feat(gateway): add APNs auth-key rotation support",
        files_changed=["src/apns/tokenProvider.js"],
        additions=88,
        deletions=14,
        tags=["push", "auth"],
        diff=(
            "diff --git a/src/apns/tokenProvider.js\n"
            "+  // rotates the .p8 signing key every 45 minutes\n"
        ),
    ),
    CommitRecord(
        sha="c02d7ba95ef4",
        author="kenji.watanabe@acme.example",
        timestamp=_C103.at("11:02:44"),
        branch="main",
        message="chore(deps): bump undici 6.19 -> 6.21",
        files_changed=["package-lock.json"],
        additions=40,
        deletions=40,
        tags=["dependency"],
        # Red herring: undici does own the timeout plumbing, so it looks guilty.
    ),
]

# --------------------------------------------------------------------------- #
# Registry & lookup
# --------------------------------------------------------------------------- #
SCENARIOS: Final[dict[str, IncidentScenario]] = {
    "INC-101": IncidentScenario(
        manifest=MANIFEST_101,
        runtime=RUNTIME_101,
        pods=PODS_101,
        logs=LOGS_101,
        events=EVENTS_101,
        metrics=METRICS_101,
        commits=COMMITS_101,
        aliases=(_P101, "payments", "payment", "fx-cache", "crashloopbackoff", "oomkilled"),
        expected_root_cause=(
            "Commit 7c4a1e9 replaced a bounded Caffeine cache with an unbounded static "
            "ConcurrentHashMap keyed per (symbol, minute), growing the Java heap until "
            "the container hit its 4GiB limit and was OOMKilled into CrashLoopBackOff."
        ),
        expected_commit="7c4a1e9d2b80",
    ),
    "INC-102": IncidentScenario(
        manifest=MANIFEST_102,
        runtime=RUNTIME_102,
        pods=PODS_102,
        logs=LOGS_102,
        events=EVENTS_102,
        metrics=METRICS_102,
        consumer_groups=CONSUMER_GROUPS_102,
        commits=COMMITS_102,
        aliases=(
            _P102,
            "telemetry",
            "vehicle-events",
            "consumer-lag",
            "kafka-lag",
            "postgres-pool",
        ),
        expected_root_cause=(
            "Migration V42 (e91c4d2) ran a multi-column ALTER TABLE with a NOT NULL default "
            "on a 41.2GB table without CONCURRENTLY or lock_timeout, holding an ACCESS "
            "EXCLUSIVE lock for 26m; every enrichment query queued behind it, exhausting the "
            "20-connection pool, stalling the poll loop past session.timeout.ms and growing lag."
        ),
        expected_commit="e91c4d20af73",
    ),
    "INC-103": IncidentScenario(
        manifest=MANIFEST_103,
        runtime=RUNTIME_103,
        pods=PODS_103,
        logs=LOGS_103,
        events=EVENTS_103,
        metrics=METRICS_103,
        commits=COMMITS_103,
        aliases=(
            _P103,
            "notifications",
            "gateway",
            "notify",
            "502",
            "504",
            "helm-timeout",
        ),
        expected_root_cause=(
            "Commit aa19f6c lowered the gateway read timeout from 2500ms to 900ms while "
            "psp-eu p99 stayed at 2.41s, so healthy upstream calls were abandoned at 900ms "
            "and surfaced as 504/502, retried into duplicates, and opened the circuit breaker."
        ),
        expected_commit="aa19f6c04b87",
    ),
}

#: Every alias (lower-cased) -> canonical incident id.
_ALIAS_INDEX: Final[dict[str, str]] = {
    key.lower(): incident_id
    for incident_id, scenario in SCENARIOS.items()
    for key in (incident_id, scenario.service, scenario.manifest.title.lower(), *scenario.aliases)
}


def list_incidents() -> list[IncidentManifest]:
    """All seeded incidents, for the discovery tool and the README."""
    return [scenario.manifest for scenario in SCENARIOS.values()]


def resolve_incident_id(query: str | None) -> str | None:
    """Map a service name, alias or incident id to the canonical ``INC-###``.

    Matching is exact on the alias index first, then a substring fallback, so
    both ``"payment-service"`` and ``"the payments crashloop"`` resolve.
    """
    if not query:
        return None
    needle = query.strip().lower()
    if not needle:
        return None
    if needle in _ALIAS_INDEX:
        return _ALIAS_INDEX[needle]
    upper = needle.upper()
    if upper in SCENARIOS:
        return upper
    for alias, incident_id in _ALIAS_INDEX.items():
        if len(needle) >= 4 and (needle in alias or alias in needle):
            return incident_id
    return None


def get_scenario(query: str | None) -> IncidentScenario | None:
    """Return the scenario for an incident id, service name, or alias."""
    incident_id = resolve_incident_id(query)
    return SCENARIOS.get(incident_id) if incident_id else None


def seeded_services() -> list[str]:
    """Service names the fixtures know about — used for 'no data' assertions."""
    return [scenario.service for scenario in SCENARIOS.values()]


__all__ = [
    "CONSUMER_GROUPS_102",
    "SCENARIOS",
    "IncidentScenario",
    "get_scenario",
    "list_incidents",
    "resolve_incident_id",
    "unknown_services",
]
