package mmdb

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"sync"
	"time"

	"github.com/netsampler/goflow2/v3/pkg/enrich"
	maxminddb "github.com/oschwald/maxminddb-golang"
)

type openedDatabase struct {
	path           string
	metricName     string
	profile        Profile
	skipPrivateIPs bool
	reader         *maxminddb.Reader
}

type Stage struct {
	databases []openedDatabase
	metrics   *Metrics

	closeOnce sync.Once
	closeErr  error
}

func NewStage(cfg *Config) (*Stage, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("mmdb: invalid config: %w", err)
	}

	// Metric labels identify databases by basename only.
	// Reject collisions rather than silently combining different databases.
	metricNames := make(map[string]string, len(cfg.Databases))
	for _, db := range cfg.Databases {
		name := filepath.Base(db.Path)
		if previous, exists := metricNames[name]; exists {
			return nil, fmt.Errorf(
				"mmdb: database filename %q is used more than once: %q and %q",
				name,
				previous,
				db.Path,
			)
		}
		metricNames[name] = db.Path
	}

	s := &Stage{
		databases: make([]openedDatabase, 0, len(cfg.Databases)),
		metrics:   getMetrics(),
	}

	for _, db := range cfg.Databases {
		reader, err := maxminddb.Open(db.Path)
		if err != nil {
			_ = s.Close()
			return nil, fmt.Errorf(
				"mmdb: open database %q: %w",
				db.Path,
				err,
			)
		}

		metricName := filepath.Base(db.Path)

		s.databases = append(s.databases, openedDatabase{
			path:           db.Path,
			metricName:     metricName,
			profile:        db.Profile,
			skipPrivateIPs: db.SkipPrivateIPs,
			reader:         reader,
		})

		s.metrics.initializeDatabase(metricName, db.Profile)

		slog.Info("mmdb: database opened",
			slog.String("path", db.Path),
			slog.String("filename", metricName),
			slog.String("profile", string(db.Profile)),
			slog.Bool("skip_private_ips", db.SkipPrivateIPs),
			slog.String("database_type", reader.Metadata.DatabaseType),
			slog.Uint64("build_epoch", uint64(reader.Metadata.BuildEpoch)),
		)
	}

	slog.Info("mmdb: initialized",
		slog.Int("databases", len(s.databases)),
		slog.String("names_language", "en"),
		slog.Bool("prometheus_metrics", true),
	)

	return s, nil
}

func (s *Stage) Name() string {
	return "mmdb"
}

func isAggregate(in *enrich.FlowEnvelope) bool {
	if in == nil || in.Msg == nil || !in.HasConnTrack {
		return false
	}

	switch in.RecordType {
	case "newConnection", "heartbeat", "endConnection":
		return true
	default:
		return false
	}
}

// Keep metric label cardinality bounded for unexpected record types.
func mmdbRecordTypeLabel(recordType string) string {
	switch recordType {
	case "newConnection", "heartbeat", "endConnection", "flowLog":
		return recordType
	case "":
		return "unset"
	default:
		return "other"
	}
}

// Instrument actual database calls only.
// Policy skips are not lookup attempts and have no lookup duration.
func (s *Stage) lookupDatabase(
	db *openedDatabase,
	ip net.IP,
	record any,
	endpoint string,
) (bool, error) {
	start := time.Now()
	_, found, err := db.reader.LookupNetwork(ip, record)

	s.metrics.DatabaseLookupDuration.WithLabelValues(
		db.metricName,
		string(db.profile),
	).Observe(time.Since(start).Seconds())

	result := "miss"
	switch {
	case err != nil:
		result = "error"
	case found:
		result = "hit"
	}

	s.metrics.DatabaseLookups.WithLabelValues(
		db.metricName,
		string(db.profile),
		endpoint,
		result,
	).Inc()

	return found, err
}

func (s *Stage) lookup(
	raw []byte,
	endpoint string,
) (*enrich.MMDBEndpoint, error) {
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		s.metrics.EndpointAddresses.WithLabelValues(
			endpoint,
			"invalid",
		).Inc()
		return nil, nil
	}

	addr = addr.Unmap()
	isPrivate := addr.IsPrivate()

	addressStatus := "non_private"
	if isPrivate {
		addressStatus = "private"
	}

	s.metrics.EndpointAddresses.WithLabelValues(
		endpoint,
		addressStatus,
	).Inc()

	var ip net.IP
	var result *enrich.MMDBEndpoint

	for i := range s.databases {
		db := &s.databases[i]

		// Private-IP policy is evaluated separately for each database.
		if isPrivate && db.skipPrivateIPs {
			s.metrics.DatabaseSkips.WithLabelValues(
				db.metricName,
				string(db.profile),
				endpoint,
				"private_ip",
			).Inc()
			continue
		}

		// Avoid allocation when all databases skip the address.
		if ip == nil {
			ip = net.IP(addr.AsSlice())
		}

		switch db.profile {
		case ProfileCity:
			var record cityRecord

			found, err := s.lookupDatabase(
				db,
				ip,
				&record,
				endpoint,
			)
			if err != nil {
				return nil, fmt.Errorf(
					"mmdb: lookup %s in %q: %w",
					addr.String(),
					db.path,
					err,
				)
			}
			if !found {
				continue
			}

			if result == nil {
				result = &enrich.MMDBEndpoint{}
			}
			record.mergeInto(result)

		case ProfileASN:
			var record asnRecord

			found, err := s.lookupDatabase(
				db,
				ip,
				&record,
				endpoint,
			)
			if err != nil {
				return nil, fmt.Errorf(
					"mmdb: lookup %s in %q: %w",
					addr.String(),
					db.path,
					err,
				)
			}
			if !found {
				continue
			}

			if result == nil {
				result = &enrich.MMDBEndpoint{}
			}
			record.mergeInto(result)
		}
	}

	return result, nil
}

func (s *Stage) Process(
	ctx context.Context,
	in *enrich.FlowEnvelope,
) ([]*enrich.FlowEnvelope, error) {
	if in == nil || in.Msg == nil {
		return nil, nil
	}

	recordType := mmdbRecordTypeLabel(in.RecordType)

	if !isAggregate(in) {
		s.metrics.InputRecords.WithLabelValues(
			recordType,
			"skipped",
		).Inc()
		return []*enrich.FlowEnvelope{in}, nil
	}

	if err := ctx.Err(); err != nil {
		s.metrics.InputRecords.WithLabelValues(
			recordType,
			"cancelled",
		).Inc()
		return nil, err
	}

	s.metrics.InputRecords.WithLabelValues(
		recordType,
		"enrich",
	).Inc()

	srcResult, err := s.lookup(in.Msg.SrcAddr, "src")
	if err != nil {
		return nil, err
	}

	dstResult, err := s.lookup(in.Msg.DstAddr, "dst")
	if err != nil {
		return nil, err
	}

	// Do not modify the original message or Conntrack-owned message.
	out := *in
	msg := *in.Msg
	out.Msg = &msg
	out.SrcMMDB = srcResult
	out.DstMMDB = dstResult

	// MMDB is the sole ASN source for aggregate output.
	msg.SrcAs = 0
	msg.DstAs = 0

	if srcResult != nil && srcResult.ASN != nil {
		msg.SrcAs = *srcResult.ASN
	}
	if dstResult != nil && dstResult.ASN != nil {
		msg.DstAs = *dstResult.ASN
	}

	// Count final merged results on successfully emitted records.
	// These counters do not confirm ClickHouse persistence.
	s.metrics.observeOutput("src", srcResult)
	s.metrics.observeOutput("dst", dstResult)

	return []*enrich.FlowEnvelope{&out}, nil
}

func (s *Stage) Flush(_ context.Context) ([]*enrich.FlowEnvelope, error) {
	return nil, nil
}

// Close must run after all processing has stopped.
func (s *Stage) Close() error {
	s.closeOnce.Do(func() {
		var errs []error

		for i := range s.databases {
			db := &s.databases[i]
			if err := db.reader.Close(); err != nil {
				errs = append(errs, fmt.Errorf(
					"mmdb: close database %q: %w",
					db.path,
					err,
				))
			}
		}

		s.closeErr = errors.Join(errs...)
	})

	return s.closeErr
}
