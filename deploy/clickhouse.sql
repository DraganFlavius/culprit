-- One row per workload and window. Re-sent batches are dropped by their token.
CREATE DATABASE IF NOT EXISTS culprit;

CREATE TABLE IF NOT EXISTS culprit.windows
(
    time               DateTime,
    node               LowCardinality(String),
    workload           LowCardinality(String),
    pods               Array(String),
    verdict            LowCardinality(String),
    risk_score         UInt8,
    explanation        String,
    cores              Float64,
    cpu_usd_month      Float64,
    net_usd_month      Float64,
    baseline_usd_month Nullable(Float64),
    top_function       String,
    top_location       String,
    tx_bytes           UInt64,
    rx_bytes           UInt64,
    unpriced_bytes     UInt64,
    overhead_percent   Float64,
    detail_level       LowCardinality(String)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(time)
ORDER BY (workload, node, time)
TTL time + INTERVAL 13 MONTH
SETTINGS non_replicated_deduplication_window = 1000;
