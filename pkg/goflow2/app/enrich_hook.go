package app

import (
	"fmt"
	"log/slog"

	"github.com/netsampler/goflow2/v3/pkg/enrich"
	"github.com/netsampler/goflow2/v3/pkg/enrich/clickhouse"
	"github.com/netsampler/goflow2/v3/pkg/enrich/conntrack"
	"github.com/netsampler/goflow2/v3/pkg/enrich/mmdb"
	"github.com/netsampler/goflow2/v3/producer"
)

type EnrichOptions struct {
	ConnTrackConfigPath  string
	MMDBConfigPath       string
	ClickHouseConfigPath string
	PassDownToTransport  bool
}

var GlobalEnrichOptions EnrichOptions

func wrapWithEnrichChain(inner producer.ProducerInterface) (producer.ProducerInterface, error) {
	opts := GlobalEnrichOptions

	if opts.ConnTrackConfigPath == "" &&
		opts.MMDBConfigPath == "" &&
		opts.ClickHouseConfigPath == "" {
		return inner, nil
	}

	// MMDB enrichment is deliberately restricted to Conntrack aggregates.
	if opts.MMDBConfigPath != "" && opts.ConnTrackConfigPath == "" {
		return nil, fmt.Errorf("app: mmdb.config requires conntrack.config")
	}

	var ctCfg *conntrack.Config
	var chCfg *clickhouse.Config
	var mmdbStage *mmdb.Stage

	if opts.ConnTrackConfigPath != "" {
		var err error
		ctCfg, err = conntrack.LoadConfig(opts.ConnTrackConfigPath)
		if err != nil {
			return nil, fmt.Errorf("app: load conntrack config: %w", err)
		}
	}

	if opts.ClickHouseConfigPath != "" {
		var err error
		chCfg, err = clickhouse.LoadConfig(opts.ClickHouseConfigPath)
		if err != nil {
			return nil, fmt.Errorf("app: load clickhouse config: %w", err)
		}
	}

	if opts.MMDBConfigPath != "" {
		mmdbCfg, err := mmdb.LoadConfig(opts.MMDBConfigPath)
		if err != nil {
			return nil, fmt.Errorf("app: load mmdb config: %w", err)
		}
		mmdbStage, err = mmdb.NewStage(mmdbCfg)
		if err != nil {
			return nil, fmt.Errorf("app: init mmdb stage: %w", err)
		}
	}

	var stages []enrich.Enricher
	var asyncSink chan *enrich.FlowEnvelope

	// If setup fails after Conntrack starts, drain its output while stopping
	// the sweeper. No producer async worker exists at this point.
	cleanup := func() {
		if asyncSink != nil {
			done := make(chan struct{})
			go func() {
				defer close(done)
				for range asyncSink {
				}
			}()

			if err := enrich.NewChain(stages...).StopBackground(); err != nil {
				slog.Error("app: enrich setup cleanup stop error",
					slog.String("error", err.Error()),
				)
			}

			close(asyncSink)
			<-done
		}

		if err := enrich.NewChain(stages...).Close(); err != nil {
			slog.Error("app: enrich setup cleanup close error",
				slog.String("error", err.Error()),
			)
		}
	}

	if ctCfg != nil {
		asyncSink = make(chan *enrich.FlowEnvelope, 65536)
		ctStage := conntrack.NewStage(ctCfg, asyncSink)
		stages = append(stages, ctStage)
	}

	if mmdbStage != nil {
		stages = append(stages, mmdbStage)
	}

	if chCfg != nil {
		chWriter, err := clickhouse.NewWriter(chCfg)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("app: init clickhouse writer: %w", err)
		}
		stages = append(stages, chWriter)
	}

	chain := enrich.NewChain(stages...)
	return enrich.NewEnrichProducer(
		inner,
		chain,
		asyncSink,
		opts.PassDownToTransport,
	), nil
}
