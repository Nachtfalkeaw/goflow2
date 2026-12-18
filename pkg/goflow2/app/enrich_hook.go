package app

import (
	"fmt"

	"github.com/netsampler/goflow2/v3/pkg/enrich"
	"github.com/netsampler/goflow2/v3/pkg/enrich/clickhouse"
	"github.com/netsampler/goflow2/v3/pkg/enrich/conntrack"
	"github.com/netsampler/goflow2/v3/producer"
)

type EnrichOptions struct {
	ConnTrackConfigPath  string
	ClickHouseConfigPath string
	PassDownToTransport  bool
}

var GlobalEnrichOptions EnrichOptions

func wrapWithEnrichChain(inner producer.ProducerInterface) (producer.ProducerInterface, error) {
	opts := GlobalEnrichOptions
	if opts.ConnTrackConfigPath == "" && opts.ClickHouseConfigPath == "" {
		return inner, nil
	}

	var stages []enrich.Enricher
	var asyncSink chan *enrich.FlowEnvelope

	if opts.ConnTrackConfigPath != "" {
		ctCfg, err := conntrack.LoadConfig(opts.ConnTrackConfigPath)
		if err != nil {
			return nil, fmt.Errorf("app: load conntrack config: %w", err)
		}
		asyncSink = make(chan *enrich.FlowEnvelope, 65536)
		ctStage := conntrack.NewStage(ctCfg, asyncSink)
		stages = append(stages, ctStage)
	}

	// Hier koennen kuenftig weitere Enricher (z. B. MaxMind GeoIP/ASN) eingehaengt werden:
	// stages = append(stages, maxmindStage)

	if opts.ClickHouseConfigPath != "" {
		chCfg, err := clickhouse.LoadConfig(opts.ClickHouseConfigPath)
		if err != nil {
			return nil, fmt.Errorf("app: load clickhouse config: %w", err)
		}
		chWriter, err := clickhouse.NewWriter(chCfg)
		if err != nil {
			return nil, fmt.Errorf("app: init clickhouse writer: %w", err)
		}
		stages = append(stages, chWriter)
	}

	chain := enrich.NewChain(stages...)
	return enrich.NewEnrichProducer(inner, chain, asyncSink, opts.PassDownToTransport), nil
}
