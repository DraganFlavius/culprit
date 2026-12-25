# Export

The agent keeps its reports on the node. In the daemon it can also send every window to your own systems, to one of these or to both:

| | ClickHouse | OpenTelemetry (OTLP over HTTP) |
|---|---|---|
| Good for | SQL over the bill, down to functions | everything a collector can reach: Prometheus, Kafka, S3, Datadog, Splunk, ... |
| Costs per workload and function | rows | metrics |
| Findings | columns `verdict`, `explanation` | log records |
| A retry after a lost answer | cannot insert twice | can count one window twice |

**Nothing gets lost on the way.** Every batch goes to disk first and stays there until the other side has taken it. An outage or a restart of the agent only delays it. `spool_mib` limits the disk space; beyond it the oldest batches go, and the next report says how many rows were lost.

## ClickHouse

Create the tables with [`deploy/clickhouse.sql`](../deploy/clickhouse.sql), then:

```toml
[clickhouse]
url = "https://clickhouse.example.com:8443"
table = "culprit.windows"
functions_table = "culprit.functions"   # leave out to export workloads only
```

The password comes from the variable `CLICKHOUSE_PASSWORD`. In the Helm chart, name a secret: `--set clickhouse.secretName=NAME`.

## OpenTelemetry

```toml
[otlp]
url = "http://otel-collector.observability:4318"
# functions = false      # costs per workload only: far fewer series
```

Headers, such as a token, come from the standard variable `OTEL_EXPORTER_OTLP_HEADERS`, for example `Authorization=Bearer%20abc`. In the Helm chart: `--set otlp.secretName=NAME`.

| Metric | Unit | Labels besides the workload |
|---|---|---|
| `culprit.workload.cost` | {USD} | `culprit.cost.type`: `cpu`, `memory`, `idle` or `network`; `culprit.traffic.class` for the last |
| `culprit.function.cost` | {USD} | `code.function.name`, `code.file.path`, `code.line.number`, `culprit.cost.type` |
| `culprit.workload.cpu.time` | s | |
| `culprit.workload.memory.usage` | By | |
| `culprit.workload.network.io` | By | `culprit.traffic.class` |
| `culprit.workload.risk.score` | 1 | |
| `culprit.agent.overhead` | % | |

The workload is in `culprit.workload` and, on Kubernetes, `k8s.namespace.name` and `k8s.container.name`. The resource says `k8s.cluster.name`, `k8s.node.name` and `cloud.availability_zone`.

Costs are deltas: what that window cost. Add them up and you have the bill. `cpu`, `memory` and `idle` of all workloads are the price of the node.

A finding is a log record with `event.name` = `culprit.finding`: `ERROR` for a suspicious process, `WARN` for a cost that rose and stayed, `INFO` when it is over.

### Prometheus, Kafka, S3

The collector does the rest. Prometheus wants running totals, which one processor makes:

```yaml
receivers:
  otlp: { protocols: { http: { endpoint: 0.0.0.0:4318 } } }
processors:
  deltatocumulative: {}
exporters:
  prometheus: { endpoint: 0.0.0.0:9464, resource_to_telemetry_conversion: { enabled: true } }
  kafka: { brokers: [kafka:9092] }
  awss3: { s3uploader: { region: eu-central-1, s3_bucket: cost } }
service:
  pipelines:
    metrics/prometheus: { receivers: [otlp], processors: [deltatocumulative], exporters: [prometheus] }
    metrics: { receivers: [otlp], exporters: [kafka, awss3] }
    logs: { receivers: [otlp], exporters: [kafka, awss3] }
```

`deltatocumulative` must see all batches of a node, so send each node to one collector: run it as a DaemonSet, or balance by `k8s.node.name`.

### Grafana

[`deploy/grafana/culprit.json`](../deploy/grafana/culprit.json) is a dashboard for these metrics: the bill by workload, function, type and destination, what changed since last week, and the risk.

![The dashboard with the numbers of a made-up shop](dashboard.png)

Import it under *Dashboards* → *New* → *Import*. If your Grafana reads dashboards from ConfigMaps, as in kube-prometheus-stack:

```sh
kubectl -n monitoring create configmap culprit-dashboard --from-file=deploy/grafana/culprit.json
kubectl -n monitoring label configmap culprit-dashboard grafana_dashboard=1
```

It needs the names that the configuration above gives: `resource_to_telemetry_conversion` turned on, and the metric suffixes of the exporter as they are by default.

### Alerts

[`deploy/prometheus/alerts.yaml`](../deploy/prometheus/alerts.yaml) is a rule file for Prometheus; its `groups` also fit into the `spec` of a `PrometheusRule`.

| Alert | When |
|---|---|
| `CulpritSuspiciousProcess` | a risk score of 60 or more |
| `CulpritWorkloadCostsMore` | for an hour, half as much again as a week ago and at least $50 a month more |
| `CulpritAgentSilent` | a node had an agent and has none for 20 minutes |
| `CulpritAgentOverBudget` | the agent used more than 1% of a node on average over an hour, for another hour |

The findings of the agent itself come sooner and name the cause. Send them to where you read logs, and use the alerts for the rest.

## A certificate of your own

Both sections take `ca`, one or more certificates in PEM form that are trusted besides the public ones:

```toml
ca = """
-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----
"""
```

CI sends real reports to a real ClickHouse and a real collector that are down at first, and compares the sums in both, and in Prometheus format, with the price of the node. The dashboard and the alerts run on a real Grafana and a real Prometheus, and may only ask for metrics that the real agent sent.
