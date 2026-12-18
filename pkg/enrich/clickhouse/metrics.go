package clickhouse

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

type Metrics struct {
	RetriesBackoff     *prometheus.CounterVec
	RetriesConnections *prometheus.CounterVec
	DroppedLines       *prometheus.CounterVec
	DroppedBytes       *prometheus.CounterVec
	FlushDuration      *prometheus.SummaryVec
	ConnectionsStatus  *prometheus.GaugeVec
	Fields             *prometheus.CounterVec
	BatchLines         *prometheus.CounterVec
	BatchBytes         *prometheus.CounterVec
	FlushErrors        *prometheus.CounterVec
	BatchesTotal       *prometheus.CounterVec
	BatchQueueSize     *prometheus.GaugeVec
}

var (
	chMetricsOnce sync.Once
	chMetricsInst *Metrics
)

func getMetrics() *Metrics {
	chMetricsOnce.Do(func() {
		chMetricsInst = &Metrics{
			RetriesBackoff: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_clickhouse_retries_backoff_total",
				Help: "Total number of backoff sleep retries triggered during ClickHouse flush.",
			}, []string{"endpoint", "tls"}),
			RetriesConnections: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_clickhouse_retries_connections_total",
				Help: "Total number of ClickHouse connection re-establish attempts during retries.",
			}, []string{"endpoint", "tls"}),
			DroppedLines: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_clickhouse_dropped_lines_total",
				Help: "Total number of flow log lines dropped after exhausting ClickHouse retries.",
			}, []string{"endpoint", "tls"}),
			DroppedBytes: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_clickhouse_dropped_bytes_total",
				Help: "Total approximate byte size of flow log lines dropped after exhausting ClickHouse retries.",
			}, []string{"endpoint", "tls"}),
			FlushDuration: promauto.NewSummaryVec(prometheus.SummaryOpts{
				Name:       "goflow2_clickhouse_flush_duration_seconds",
				Help:       "Duration of ClickHouse batch flush operations in seconds.",
				Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
			}, []string{"endpoint", "tls"}),
			ConnectionsStatus: promauto.NewGaugeVec(prometheus.GaugeOpts{
				Name: "goflow2_clickhouse_connections_status",
				Help: "Current ClickHouse connection health status (1 = active/healthy, 0 = inactive).",
			}, []string{"endpoint", "tls", "status"}),
			Fields: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_clickhouse_fields_total",
				Help: "Total number of ClickHouse table columns discovered by mapping status.",
			}, []string{"endpoint", "tls", "status"}),
			BatchLines: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_clickhouse_batch_lines_total",
				Help: "Total number of flow log lines successfully written to ClickHouse.",
			}, []string{"endpoint", "tls"}),
			BatchBytes: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_clickhouse_batch_bytes_total",
				Help: "Total approximate byte size of flow log batches successfully written to ClickHouse.",
			}, []string{"endpoint", "tls"}),
			FlushErrors: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_clickhouse_flush_errors_total",
				Help: "Total number of ClickHouse batch flush errors by failure reason.",
			}, []string{"endpoint", "tls", "reason"}),
			BatchesTotal: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_clickhouse_batches_total",
				Help: "Total number of ClickHouse batch flush operations by status.",
			}, []string{"endpoint", "tls", "status"}),
			BatchQueueSize: promauto.NewGaugeVec(prometheus.GaugeOpts{
				Name: "goflow2_clickhouse_batch_queue_size",
				Help: "Current number of flow log records waiting in the ClickHouse batch buffer.",
			}, []string{"endpoint", "tls"}),
		}
	})
	return chMetricsInst
}
