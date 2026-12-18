package clickhouse

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/netsampler/goflow2/v3/pkg/enrich"
	"log/slog"
)

type chRecord struct {
	env  *enrich.FlowEnvelope
	args []any
}

type Writer struct {
	mu      sync.Mutex
	cfg     *Config
	conn    clickhouse.Conn
	options *clickhouse.Options
	metrics *Metrics

	query       string
	columns     []compiledColumn
	initialized bool

	writeTimeout time.Duration
	dialTimeout  time.Duration
	batchTimeout time.Duration
	minBackoff   time.Duration
	maxBackoff   time.Duration
	maxLines     int
	maxBytes     int

	records      []chRecord
	currentBytes int
	lastFlush    time.Time

	endpointLabel string
	tlsLabel      string

	fieldConverted float64
	fieldUnchanged float64

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewWriter(cfg *Config) (*Writer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	dialTimeout, _ := time.ParseDuration(cfg.DialTimeout)
	writeTimeout, _ := time.ParseDuration(cfg.WriteTimeout)
	connMaxLifetime, _ := time.ParseDuration(cfg.ConnMaxLifetime)
	batchTimeout, _ := time.ParseDuration(cfg.BatchTimeout)
	minBackoff, _ := time.ParseDuration(cfg.MinBackoff)
	maxBackoff, _ := time.ParseDuration(cfg.MaxBackoff)

	options := &clickhouse.Options{
		Addr: []string{cfg.Address},
		Auth: clickhouse.Auth{
			Database: cfg.Database,
			Username: cfg.User,
			Password: cfg.Password,
		},
		DialTimeout:     dialTimeout,
		MaxOpenConns:    cfg.MaxOpenConns,
		ConnMaxLifetime: connMaxLifetime,
		Settings: clickhouse.Settings{
			"async_insert":                     cfg.AsyncInsert,
			"wait_for_async_insert":            cfg.WaitForAsyncInsert,
			"input_format_skip_unknown_fields": 1,
		},
	}

	if cfg.Protocol == "http" {
		options.Protocol = clickhouse.HTTP
	} else {
		options.Protocol = clickhouse.Native
	}

	tlsLabel := "false"
	if cfg.TLS {
		tlsLabel = "true"
		options.TLS = &tls.Config{InsecureSkipVerify: cfg.TLSInsecureSkipVerify}
	}

	w := &Writer{
		cfg:           cfg,
		options:       options,
		metrics:       getMetrics(),
		writeTimeout:  writeTimeout,
		dialTimeout:   dialTimeout,
		batchTimeout:  batchTimeout,
		minBackoff:    minBackoff,
		maxBackoff:    maxBackoff,
		maxLines:      cfg.BatchMaxLines,
		maxBytes:      cfg.BatchMaxSizeMb * 1024 * 1024,
		records:       make([]chRecord, 0, cfg.BatchMaxLines),
		lastFlush:     time.Now(),
		endpointLabel: cfg.Address,
		tlsLabel:      tlsLabel,
		stopCh:        make(chan struct{}),
	}

	w.setConnectionStatus(false)

	slog.Info("clickhouse: writer initialized",
		slog.String("address", cfg.Address),
		slog.String("database", cfg.Database),
		slog.String("table", cfg.Table),
		slog.String("protocol", cfg.Protocol),
		slog.String("connection_mode", cfg.ConnectionMode),
	)

	if cfg.ConnectionMode == "strict" {
		w.mu.Lock()
		err := w.initializeConnection()
		w.mu.Unlock()
		if err != nil {
			return nil, fmt.Errorf("strict mode init failed: %w", err)
		}
	} else {
		slog.Warn("clickhouse: running in lazy mode, connection will be established on first batch flush")
	}

	w.wg.Add(1)
	go w.flushLoop()

	return w, nil
}

func (w *Writer) Name() string {
	return "clickhouse_writer"
}

func (w *Writer) Process(_ context.Context, in *enrich.FlowEnvelope) ([]*enrich.FlowEnvelope, error) {
	if in == nil || in.Msg == nil {
		return nil, nil
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.initialized && !w.initializeWithRetries() {
		w.dropRows(1, 256)
		return nil, nil
	}

	args, estBytes := w.convertEnvelope(in, true)
	w.records = append(w.records, chRecord{env: in, args: args})
	w.currentBytes += estBytes
	w.metrics.BatchQueueSize.WithLabelValues(w.endpointLabel, w.tlsLabel).Set(float64(len(w.records)))

	if len(w.records) >= w.maxLines {
		w.flushWithLock("max lines limit")
	} else if w.currentBytes >= w.maxBytes {
		w.flushWithLock("max size limit")
	}
	return []*enrich.FlowEnvelope{in}, nil
}

func (w *Writer) Flush(_ context.Context) ([]*enrich.FlowEnvelope, error) {
	w.mu.Lock()
	w.flushWithLock("explicit flush")
	w.mu.Unlock()
	return nil, nil
}

func (w *Writer) Close() error {
	close(w.stopCh)
	w.wg.Wait()
	w.mu.Lock()
	w.flushWithLock("shutdown")
	w.invalidateConnection()
	w.mu.Unlock()
	return nil
}

func (w *Writer) flushLoop() {
	defer w.wg.Done()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-w.stopCh:
			return
		case <-ticker.C:
			w.mu.Lock()
			if len(w.records) > 0 && time.Since(w.lastFlush) >= w.batchTimeout {
				w.flushWithLock("timeout limit")
			}
			w.mu.Unlock()
		}
	}
}

func (w *Writer) flushWithLock(reason string) {
	if len(w.records) == 0 {
		return
	}
	count := len(w.records)
	bytes := w.currentBytes
	start := time.Now()

	slog.Info("clickhouse: flushing batch", slog.String("reason", reason), slog.Int("lines", count), slog.Int("bytes", bytes))

	success := false
	for attempt := 0; attempt <= w.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			backoff := w.backoffForAttempt(attempt)
			w.metrics.RetriesBackoff.WithLabelValues(w.endpointLabel, w.tlsLabel).Inc()
			time.Sleep(backoff)
		}
		if !w.initialized {
			if attempt > 0 {
				w.metrics.RetriesConnections.WithLabelValues(w.endpointLabel, w.tlsLabel).Inc()
			}
			if err := w.initializeConnection(); err != nil {
				w.recordFlushError("connection_error", err, attempt, count)
				continue
			}
		}
		if err := w.sendCurrentBatch(); err != nil {
			w.recordFlushError("send_error", err, attempt, count)
			w.invalidateConnection()
			continue
		}
		success = true
		break
	}

	w.metrics.FlushDuration.WithLabelValues(w.endpointLabel, w.tlsLabel).Observe(time.Since(start).Seconds())
	if success {
		w.metrics.BatchLines.WithLabelValues(w.endpointLabel, w.tlsLabel).Add(float64(count))
		w.metrics.BatchBytes.WithLabelValues(w.endpointLabel, w.tlsLabel).Add(float64(bytes))
		w.metrics.BatchesTotal.WithLabelValues(w.endpointLabel, w.tlsLabel, "success").Inc()
		slog.Info("clickhouse: batch flushed", slog.Int("lines", count), slog.Int("bytes", bytes), slog.Duration("duration", time.Since(start)))
		w.setConnectionStatus(true)
	} else {
		w.metrics.BatchesTotal.WithLabelValues(w.endpointLabel, w.tlsLabel, "failed").Inc()
		w.dropRows(count, bytes)
	}
	w.resetBatch()
}

func (w *Writer) sendCurrentBatch() error {
	ctx, cancel := context.WithTimeout(context.Background(), w.writeTimeout)
	defer cancel()

	batch, err := w.conn.PrepareBatch(ctx, w.query)
	if err != nil {
		return err
	}
	for i := range w.records {
		rec := &w.records[i]
		if len(rec.args) != len(w.columns) {
			rec.args, _ = w.convertEnvelope(rec.env, false)
		}
		if err := batch.Append(rec.args...); err != nil {
			_ = batch.Abort()
			return err
		}
	}
	return batch.Send()
}

func (w *Writer) initializeWithRetries() bool {
	for attempt := 0; attempt <= w.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			backoff := w.backoffForAttempt(attempt)
			w.metrics.RetriesBackoff.WithLabelValues(w.endpointLabel, w.tlsLabel).Inc()
			w.metrics.RetriesConnections.WithLabelValues(w.endpointLabel, w.tlsLabel).Inc()
			time.Sleep(backoff)
		}
		if err := w.initializeConnection(); err == nil {
			return true
		}
		w.metrics.FlushErrors.WithLabelValues(w.endpointLabel, w.tlsLabel, "connection_error").Inc()
	}
	return false
}

func (w *Writer) initializeConnection() error {
	w.invalidateConnection()

	conn, err := clickhouse.Open(w.options)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), w.dialTimeout)
	err = conn.Ping(ctx)
	cancel()
	if err != nil {
		_ = conn.Close()
		return err
	}

	ctx, cancel = context.WithTimeout(context.Background(), w.writeTimeout)
	rows, err := conn.Query(ctx, fmt.Sprintf("SELECT * FROM `%s`.`%s` LIMIT 1",
		strings.ReplaceAll(w.cfg.Database, "`", "``"),
		strings.ReplaceAll(w.cfg.Table, "`", "``")))
	cancel()
	if err != nil {
		_ = conn.Close()
		return err
	}
	defer rows.Close()

	colTypes := rows.ColumnTypes()
	if len(colTypes) == 0 {
		_ = conn.Close()
		return fmt.Errorf("clickhouse table %s.%s has no columns", w.cfg.Database, w.cfg.Table)
	}

	cols := make([]compiledColumn, 0, len(colTypes))
	quotedNames := make([]string, 0, len(colTypes))
	for _, ct := range colTypes {
		name := ct.Name()
		dbType := strings.ToUpper(ct.DatabaseTypeName())
		cols = append(cols, compiledColumn{
			name:      name,
			dbType:    dbType,
			extractor: buildColumnExtractor(name, dbType, w.cfg),
		})
		quotedNames = append(quotedNames, "`"+strings.ReplaceAll(name, "`", "``")+"`")
	}

	w.conn = conn
	w.columns = cols
	w.query = fmt.Sprintf("INSERT INTO `%s`.`%s` (%s)",
		strings.ReplaceAll(w.cfg.Database, "`", "``"),
		strings.ReplaceAll(w.cfg.Table, "`", "``"),
		strings.Join(quotedNames, ", "))
	w.initialized = true
	w.setConnectionStatus(true)
	slog.Info("clickhouse: connected and schema compiled", slog.Int("columns", len(cols)), slog.String("database", w.cfg.Database), slog.String("table", w.cfg.Table))
	if w.cfg.LogFieldDataTypeInformation {
		presentNorm := make(map[string]bool, len(cols))
		byStatus := map[string][]string{}
		for _, c := range cols {
			presentNorm[normalizeColName(c.name)] = true
			st, goType, ok := classifyColumnMapping(c.name, c.dbType, w.cfg)
			if !ok {
				continue
			}
			entry := fmt.Sprintf("%s[go=%s -> clickhouse=%s]", c.name, goType, c.dbType)
			byStatus[st] = append(byStatus[st], entry)
		}
		for _, st := range []string{"unchanged", "converted", "clickhouse_type_mismatch"} {
			if len(byStatus[st]) > 0 {
				slog.Info("clickhouse: schema columns", slog.String("status", st), slog.Int("count", len(byStatus[st])), slog.Any("columns", byStatus[st]))
			}
		}
		var missing []string
		for _, kf := range allKnownEnvelopeFields() {
			if !presentNorm[normalizeColName(kf.name)] {
				missing = append(missing, fmt.Sprintf("%s[go=%s]", kf.name, kf.goType))
			}
		}
		if len(missing) > 0 {
			slog.Info("clickhouse: schema columns", slog.String("status", "clickhouse_column_not_exists"), slog.Int("count", len(missing)), slog.Any("columns", missing))
		}
	}
	return nil
}

func (w *Writer) invalidateConnection() {
	if w.conn != nil {
		_ = w.conn.Close()
	}
	w.conn = nil
	w.initialized = false
	w.columns = nil
	w.query = ""
	w.setConnectionStatus(false)
}

func (w *Writer) convertEnvelope(env *enrich.FlowEnvelope, countMetrics bool) ([]any, int) {
	args := make([]any, len(w.columns))
	estBytes := 64
	for i := range w.columns {
		val, converted := w.columns[i].extractor(env)
		args[i] = val
		if val != nil {
			estBytes += 8
			if countMetrics {
				if converted {
					w.fieldConverted++
				} else {
					w.fieldUnchanged++
				}
			}
		}
	}
	return args, estBytes
}

func (w *Writer) recordFlushError(reason string, err error, attempt, count int) {
	w.metrics.FlushErrors.WithLabelValues(w.endpointLabel, w.tlsLabel, reason).Inc()
	w.setConnectionStatus(false)
	slog.Warn("clickhouse: flush failed", slog.Int("attempt", attempt+1), slog.Int("max_attempts", w.cfg.MaxRetries+1), slog.Int("lines", count), slog.String("error", err.Error()))
}

func (w *Writer) dropRows(lines, bytes int) {
	w.metrics.DroppedLines.WithLabelValues(w.endpointLabel, w.tlsLabel).Add(float64(lines))
	w.metrics.DroppedBytes.WithLabelValues(w.endpointLabel, w.tlsLabel).Add(float64(bytes))
}

func (w *Writer) resetBatch() {
	w.records = w.records[:0]
	w.currentBytes = 0
	w.metrics.BatchQueueSize.WithLabelValues(w.endpointLabel, w.tlsLabel).Set(0)
	w.lastFlush = time.Now()
	w.metrics.Fields.WithLabelValues(w.endpointLabel, w.tlsLabel, "converted").Add(w.fieldConverted)
	w.metrics.Fields.WithLabelValues(w.endpointLabel, w.tlsLabel, "unchanged").Add(w.fieldUnchanged)
	w.fieldConverted = 0
	w.fieldUnchanged = 0
}

func (w *Writer) setConnectionStatus(healthy bool) {
	v := 0.0
	if healthy {
		v = 1.0
	}
	w.metrics.ConnectionsStatus.WithLabelValues(w.endpointLabel, w.tlsLabel, "healthy").Set(v)
}

func (w *Writer) backoffForAttempt(attempt int) time.Duration {
	b := w.minBackoff
	for i := 1; i < attempt; i++ {
		if b >= w.maxBackoff {
			return w.maxBackoff
		}
		b *= 2
	}
	if b > w.maxBackoff {
		return w.maxBackoff
	}
	return b
}
