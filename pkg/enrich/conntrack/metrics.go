package conntrack

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

type Metrics struct {
	InputRecords       *prometheus.CounterVec
	OutputRecords      *prometheus.CounterVec
	ProcessedBytes     *prometheus.CounterVec
	ProcessedPackets   *prometheus.CounterVec
	InitiatorDecisions *prometheus.CounterVec
	CounterEvents      *prometheus.CounterVec
	EventsTotal        *prometheus.CounterVec
	Connections        *prometheus.GaugeVec
	MemoryConnections  prometheus.Gauge
	StageDuration      *prometheus.SummaryVec
	StateOps           *prometheus.CounterVec
	HashErrors         *prometheus.CounterVec
}

var (
	metricsOnce sync.Once
	metricsInst *Metrics
)

func getMetrics() *Metrics {
	metricsOnce.Do(func() {
		metricsInst = &Metrics{
			InputRecords: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_conntrack_input_records_total",
				Help: "Total number of incoming flow records processed by FastConnTrack.",
			}, []string{"router", "classification"}),

			OutputRecords: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_conntrack_output_records_total",
				Help: "Total number of outgoing flow records emitted by FastConnTrack.",
			}, []string{"router", "type"}),

			ProcessedBytes: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_conntrack_processed_bytes_total",
				Help: "Total delta bytes tracked by FastConnTrack split by router and direction.",
			}, []string{"router", "direction"}),

			ProcessedPackets: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_conntrack_processed_packets_total",
				Help: "Total delta packets tracked by FastConnTrack split by router and direction.",
			}, []string{"router", "direction"}),

			InitiatorDecisions: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_conntrack_initiator_decisions_total",
				Help: "How client (A) and server (B) roles were determined for new connections.",
			}, []string{"router", "method", "filename"}),

			CounterEvents: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_conntrack_counter_events_total",
				Help: "Counter handling decisions for flow counters, including baseline/count policy, resets, duplicate records, stale out-of-order cumulative records, missing timestamps and epoch gaps.",
			}, []string{"router", "proto", "direction", "mode", "event"}),

			EventsTotal: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_conntrack_events_total",
				Help: "Lifecycle phase events processed by FastConnTrack.",
			}, []string{"router", "group", "phase"}),

			Connections: promauto.NewGaugeVec(prometheus.GaugeOpts{
				Name: "goflow2_conntrack_connections",
				Help: "Current number of tracked connections in memory split by scheduling group and state.",
			}, []string{"group", "state"}),

			MemoryConnections: promauto.NewGauge(prometheus.GaugeOpts{
				Name: "goflow2_conntrack_memory_connections",
				Help: "Total number of connections currently stored in memory across all shards.",
			}),

			StageDuration: promauto.NewSummaryVec(prometheus.SummaryOpts{
				Name:       "goflow2_conntrack_stage_duration_seconds",
				Help:       "Duration of FastConnTrack processing stages in seconds.",
				Objectives: map[float64]float64{0.5: 0.05, 0.9: 0.01, 0.99: 0.001},
			}, []string{"stage"}),

			StateOps: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_conntrack_state_operations_total",
				Help: "State snapshot save and load operations.",
			}, []string{"operation", "status"}),

			HashErrors: promauto.NewCounterVec(prometheus.CounterOpts{
				Name: "goflow2_conntrack_hash_errors_total",
				Help: "Total number of hash key construction errors by field.",
			}, []string{"field"}),
		}
	})
	return metricsInst
}
