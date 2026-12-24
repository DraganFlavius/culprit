-- Re-sent batches are dropped by their token. Dollars, seconds and bytes are what
-- the window really cost, so they can be summed. *_usd_month are rates: never sum them.
CREATE DATABASE IF NOT EXISTS culprit;

-- One row per workload and window. cpu_usd + memory_usd + idle_usd over all rows of a
-- window is the price of the node: "(culprit)" is the agent, "(small workloads)" the rest.
CREATE TABLE IF NOT EXISTS culprit.windows
(
    time               DateTime,
    cluster            LowCardinality(String),
    zone               LowCardinality(String),
    node               LowCardinality(String),
    workload           LowCardinality(String),        -- namespace/owner/container
    namespace          LowCardinality(String) ALIAS splitByChar('/', workload)[1],
    owner              LowCardinality(String) ALIAS splitByChar('/', workload)[2],
    container          LowCardinality(String) ALIAS splitByChar('/', workload)[3],
    pods               Array(String),
    seconds            Float64,
    cpu_seconds        Float64,
    cpu_usd            Float64,                       -- cores it used, at the node's price
    memory_gib         Float64,                       -- average over the window
    memory_usd         Float64,
    idle_usd           Float64,                       -- its share of the cores and memory nobody used
    net_usd            Float64,
    traffic_usd        Map(LowCardinality(String), Float64),  -- by class: ['cross-az'], ['internet']
    traffic_bytes      Map(LowCardinality(String), UInt64),
    unpriced_bytes     UInt64,
    usd_month          Float64,
    baseline_usd_month Nullable(Float64),
    verdict            LowCardinality(String),
    risk_score         UInt8,
    explanation        String,
    top_function       String,
    top_location       String,
    overhead_percent   Float64,
    detail_level       LowCardinality(String)
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(time)
ORDER BY (cluster, workload, node, time)
TTL time + INTERVAL 13 MONTH
SETTINGS non_replicated_deduplication_window = 1000;

-- One row per function, workload and window. A workload's rows add up to its
-- cpu_usd and net_usd above. *_error is the 95% sampling error, as a fraction.
CREATE TABLE IF NOT EXISTS culprit.functions
(
    time        DateTime,
    cluster     LowCardinality(String),
    node        LowCardinality(String),
    workload    LowCardinality(String),
    function    LowCardinality(String),
    location    LowCardinality(String),
    cpu_seconds Float64,
    cpu_usd     Float64,
    cpu_error   Float32,
    net_usd     Float64,
    net_error   Float32
)
ENGINE = MergeTree
PARTITION BY toYYYYMM(time)
ORDER BY (cluster, workload, function, node, time)
TTL time + INTERVAL 3 MONTH
SETTINGS non_replicated_deduplication_window = 1000;

-- The bill, per day and workload. Compare sum(total_usd) with the invoice.
CREATE VIEW IF NOT EXISTS culprit.daily AS
SELECT
    toDate(time)          AS day,
    cluster,
    workload,
    sum(cpu_usd)          AS cpu_usd,
    sum(memory_usd)       AS memory_usd,
    sum(idle_usd)         AS idle_usd,
    sumMap(traffic_usd)   AS traffic_usd,
    sum(w.cpu_usd + w.memory_usd + w.idle_usd + w.net_usd) AS total_usd,
    max(risk_score)       AS risk_score,
    argMax(top_function, w.cpu_usd + w.net_usd) AS top_function
FROM culprit.windows AS w
GROUP BY day, cluster, workload;
