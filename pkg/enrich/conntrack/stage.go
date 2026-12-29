package conntrack

import (
	"context"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	flowpb "github.com/netsampler/goflow2/v3/pb"
	"github.com/netsampler/goflow2/v3/pkg/enrich"
)

type Stage struct {
	cfg           *Config
	metrics       *Metrics
	startCutoffNs uint64
	hashPlan      *compiledHashPlan
	shards        []shard

	outNewConn bool
	outEndConn bool
	outHeartbt bool
	outFlowLog bool

	groupActiveCounts      []atomic.Int64
	groupTerminatingCounts []atomic.Int64

	asyncOut chan *enrich.FlowEnvelope
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func NewStage(cfg *Config, asyncSink chan *enrich.FlowEnvelope) *Stage {
	s := &Stage{
		cfg:                    cfg,
		metrics:                getMetrics(),
		hashPlan:               compileHashPlan(&cfg.KeyDefinition),
		shards:                 make([]shard, cfg.Shards),
		groupActiveCounts:      make([]atomic.Int64, len(cfg.Scheduling)),
		groupTerminatingCounts: make([]atomic.Int64, len(cfg.Scheduling)),
		asyncOut:               asyncSink,
		stopCh:                 make(chan struct{}),
	}

	for i := range s.shards {
		s.shards[i].longTerm = make(map[CanonicalKey]LongTermState)
		s.shards[i].shortTerm = make(map[CanonicalKey]*ShortTermWindow)
	}

	for _, rt := range cfg.OutputRecordTypes {
		switch rt {
		case RecordNewConnection:
			s.outNewConn = true
		case RecordEndConnection:
			s.outEndConn = true
		case RecordHeartbeat:
			s.outHeartbt = true
		case RecordFlowLog:
			s.outFlowLog = true
		}
	}

	cutoff := time.Now().Add(cfg.StartTimeOffset.Duration).UnixNano()
	if cutoff > 0 {
		s.startCutoffNs = uint64(cutoff)
	}

	if err := s.loadSnapshot(); err != nil {
		slog.Warn("conntrack: failed to load state snapshot",
			slog.String("error", err.Error()),
		)
	}

	communicationRuleCount := 0
	if cfg.communicationRules != nil {
		communicationRuleCount = len(cfg.communicationRules.rules)
	}

	slog.Info("conntrack: initialized",
		slog.Int("shards", cfg.Shards),
		slog.String("default_counter_mode", string(cfg.DefaultCounterMode)),
		slog.Int("counter_rules", len(cfg.CounterRules)),
		slog.Int("communication_rules", communicationRuleCount),
		slog.Int("scheduling_groups", len(cfg.Scheduling)),
		slog.Duration("sweep_interval", cfg.SweepInterval.Duration),
	)

	s.wg.Add(1)
	go s.sweepLoop()

	return s
}

func (s *Stage) Name() string {
	return "fast_conntrack"
}

func (s *Stage) resolveCounterPolicy(in *enrich.FlowEnvelope) (CounterMode, CumulativeNonSynMode, bool) {
	msg := in.Msg
	var samplerAddr netip.Addr
	hasSampler := false

	if a, ok := netip.AddrFromSlice(msg.SamplerAddress); ok {
		samplerAddr = a.Unmap()
		hasSampler = true
	}

	flowTypeStr := msg.Type.String()

	for i := range s.cfg.CounterRules {
		r := &s.cfg.CounterRules[i]

		if r.LocalPort > 0 && in.LocalPort != r.LocalPort {
			continue
		}
		if r.FlowType != "" && r.FlowType != flowTypeStr {
			continue
		}
		if len(r.prefixes) > 0 {
			if !hasSampler {
				continue
			}

			ipMatched := false
			for _, p := range r.prefixes {
				if p.Contains(samplerAddr) {
					ipMatched = true
					break
				}
			}
			if !ipMatched {
				continue
			}
		}

		nonSyn := s.cfg.CumulativeNonSynMode
		if r.CumulativeNonSynMode != "" {
			nonSyn = r.CumulativeNonSynMode
		}
		applySampling := s.cfg.ApplySamplingRate
		if r.ApplySamplingRate != nil {
			applySampling = *r.ApplySamplingRate
		}
		return r.CounterMode, nonSyn, applySampling
	}

	return s.cfg.DefaultCounterMode, s.cfg.CumulativeNonSynMode, s.cfg.ApplySamplingRate
}

func (s *Stage) matchSchedulingGroup(msg *flowpb.FlowMessage) uint16 {
	for i := range s.cfg.Scheduling {
		g := &s.cfg.Scheduling[i]
		if len(g.Selector) == 0 {
			return uint16(i)
		}

		matched := true
		for k, expected := range g.Selector {
			if !matchFieldSelector(msg, k, expected) {
				matched = false
				break
			}
		}
		if matched {
			return uint16(i)
		}
	}

	return uint16(len(s.cfg.Scheduling) - 1)
}

func matchFieldSelector(msg *flowpb.FlowMessage, key, expected string) bool {
	expected = strings.TrimSpace(expected)

	if strings.Contains(expected, ",") || strings.HasPrefix(expected, "!") {
		hasPos, posMatched := false, false

		for _, part := range strings.Split(expected, ",") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}

			if strings.HasPrefix(p, "!") {
				if matchFieldSelector(msg, key, strings.TrimPrefix(p, "!")) {
					return false
				}
			} else {
				hasPos = true
				if matchFieldSelector(msg, key, p) {
					posMatched = true
				}
			}
		}

		return !hasPos || posMatched
	}

	switch normalizeConfigKey(key) {
	case "proto":
		return strconv.FormatUint(uint64(msg.Proto), 10) == expected
	case "port":
		return strconv.FormatUint(uint64(msg.SrcPort), 10) == expected ||
			strconv.FormatUint(uint64(msg.DstPort), 10) == expected
	default:
		return false
	}
}

// A flowLog retains only the independent original ingest message and the
// two agreed metadata fields. No aggregate or MMDB metadata is copied.
func buildFlowLogEnvelope(in *enrich.FlowEnvelope, key CanonicalKey) *enrich.FlowEnvelope {
	if in == nil || in.Msg == nil {
		return nil
	}

	return &enrich.FlowEnvelope{
		Msg:        cloneOriginalFlowMsg(in.Msg),
		HashID:     [16]byte(key),
		RecordType: string(RecordFlowLog),
	}
}

func (s *Stage) Process(_ context.Context, in *enrich.FlowEnvelope) ([]*enrich.FlowEnvelope, error) {
	procStart := time.Now()
	defer func() {
		s.metrics.StageDuration.WithLabelValues("process").
			Observe(time.Since(procStart).Seconds())
	}()

	if in == nil || in.Msg == nil {
		return nil, nil
	}
	msg := in.Msg

	if s.cfg.BypassConntrackUnsupportedProtocols && !isSupportedTransport(msg.Proto) {
		router := routerLabel(msg)
		s.metrics.InputRecords.WithLabelValues(router, "bypassed").Inc()
		s.metrics.EventsTotal.WithLabelValues(router, "bypassed", "bypassed").Inc()
		return []*enrich.FlowEnvelope{in}, nil
	}

	key, isForward, hashID, ok := s.hashPlan.buildKey(msg, s.metrics)
	if !ok {
		return nil, nil
	}

	sh := &s.shards[hashID%uint64(len(s.shards))]
	nowSec := uint32(time.Now().Unix())
	router := routerLabel(msg)
	counterMode, nonSynMode, applySampling := s.resolveCounterPolicy(in)

	var emitted []*enrich.FlowEnvelope

	lockStart := time.Now()
	sh.mu.Lock()
	s.metrics.StageDuration.WithLabelValues("shard_lock").
		Observe(time.Since(lockStart).Seconds())

	state, exists := sh.longTerm[key]

	if !exists {
		if s.cfg.MaxConnectionsTracked > 0 &&
			len(sh.longTerm) >= (s.cfg.MaxConnectionsTracked/len(s.shards)+1) {
			sh.mu.Unlock()
			s.metrics.InputRecords.WithLabelValues(router, "discarded_max_conn").Inc()
			return nil, nil
		}

		groupIdx := s.matchSchedulingGroup(msg)
		grp := &s.cfg.Scheduling[groupIdx]

		decision := detectInitiatorIsSrc(msg, s.cfg, s.metrics)
		s.metrics.InitiatorDecisions.WithLabelValues(
			router,
			decision.method,
			decision.filename,
		).Inc()

		var flags uint8
		abIsForward := isForward
		if !decision.initiatorIsSrc {
			abIsForward = !isForward
		}
		if abIsForward {
			flags |= flagABIsForward
		}

		state = LongTermState{
			LastSeenSec:                     nowSec,
			ExpirySec:                       nowSec + uint32(grp.EndConnectionTimeout.Duration.Seconds()),
			NextHbSec:                       nowSec + uint32(grp.HeartbeatInterval.Duration.Seconds()),
			GroupIdx:                        groupIdx,
			Flags:                           flags,
			SwapMethod:                      swapMethodCode(decision.method),
			CommunicationRuleName:           decision.communicationRuleName,
			CommunicationRuleSkipCandidates: decision.communicationRuleSkipCandidates,
		}

		s.groupActiveCounts[groupIdx].Add(1)
		s.metrics.InputRecords.WithLabelValues(router, "transport_tracked").Inc()
		s.metrics.EventsTotal.WithLabelValues(router, grp.Name, "new").Inc()
	} else {
		s.metrics.InputRecords.WithLabelValues(router, "transport_tracked").Inc()
		s.metrics.EventsTotal.WithLabelValues(
			router,
			s.cfg.Scheduling[state.GroupIdx].Name,
			"update",
		).Inc()
	}

	abIsForward := (state.Flags & flagABIsForward) != 0
	isDirAB := isForward == abIsForward

	deltaBytes, deltaPkts, accepted := s.computeDeltas(
		msg,
		&state,
		exists,
		isDirAB,
		counterMode,
		nonSynMode,
		applySampling,
	)

	if !accepted {
		sh.longTerm[key] = state
		sh.mu.Unlock()

		if s.outFlowLog {
			emitted = append(emitted, buildFlowLogEnvelope(in, key))
			s.metrics.OutputRecords.WithLabelValues(router, string(RecordFlowLog)).Inc()
		}
		return emitted, nil
	}

	msgAB := cloneFlowMsg(msg)
	if applySampling && counterMode == CounterModeDelta && msgAB.SamplingRate > 1 {
		msgAB.SamplingRate = 1
	}
	needSwapToAB := isForward != abIsForward

	if s.hashPlan.isBidi && needSwapToAB {
		for i := range s.hashPlan.fieldsA {
			swapConfiguredPair(msgAB, s.hashPlan.fieldsA[i], s.hashPlan.fieldsB[i])
		}
	}

	win, winExists := sh.shortTerm[key]
	if !winExists {
		win = &ShortTermWindow{
			LatestMsg:       msgAB,
			HashID:          key,
			MinStartNs:      msg.TimeFlowStartNs,
			MaxEndNs:        msg.TimeFlowEndNs,
			UnionTCPFlags:   msg.TcpFlags,
			TCPFlagsHistory: []uint8{uint8(msg.TcpFlags)},
		}
		sh.shortTerm[key] = win

		grp := &s.cfg.Scheduling[state.GroupIdx]
		if (state.Flags&flagTerminating) == 0 && grp.HeartbeatInterval.Duration > 0 {
			activeNext := nowSec + uint32(grp.HeartbeatInterval.Duration.Seconds())
			if (state.Flags&flagReported) != 0 || state.NextHbSec == 0 || state.NextHbSec > activeNext {
				state.NextHbSec = activeNext
			}
		}
	} else {
		win.LatestMsg = msgAB

		if msg.TimeFlowStartNs > 0 &&
			(win.MinStartNs == 0 || msg.TimeFlowStartNs < win.MinStartNs) {
			win.MinStartNs = msg.TimeFlowStartNs
		}
		if msg.TimeFlowEndNs > win.MaxEndNs {
			win.MaxEndNs = msg.TimeFlowEndNs
		}

		win.UnionTCPFlags |= msg.TcpFlags
		if len(win.TCPFlagsHistory) < 64 {
			win.TCPFlagsHistory = append(win.TCPFlagsHistory, uint8(msg.TcpFlags))
		}
	}
	win.UpdateCount++

	if isDirAB {
		win.BytesABDelta += deltaBytes
		win.PacketsABDelta += deltaPkts
		s.metrics.ProcessedBytes.WithLabelValues(router, "AB").Add(float64(deltaBytes))
		s.metrics.ProcessedPackets.WithLabelValues(router, "AB").Add(float64(deltaPkts))
	} else {
		win.BytesBADelta += deltaBytes
		win.PacketsBADelta += deltaPkts
		s.metrics.ProcessedBytes.WithLabelValues(router, "BA").Add(float64(deltaBytes))
		s.metrics.ProcessedPackets.WithLabelValues(router, "BA").Add(float64(deltaPkts))
	}

	grp := &s.cfg.Scheduling[state.GroupIdx]
	state.LastSeenSec = nowSec
	state.LastMsg = msgAB

	if s.cfg.TCPFlags.DetectEndConnection && msg.Proto == 6 {
		if (msg.TcpFlags & tcpFlagRST) != 0 {
			state.Flags |= flagRSTSeen
		}
		if (msg.TcpFlags & tcpFlagFIN) != 0 {
			if isDirAB {
				state.Flags |= flagFinAB
			} else {
				state.Flags |= flagFinBA
			}
		}

		shouldTerminate := (state.Flags&flagRSTSeen) != 0 ||
			((state.Flags&flagFinAB) != 0 && (state.Flags&flagFinBA) != 0)

		if shouldTerminate && (state.Flags&flagTerminating) == 0 {
			state.Flags |= flagTerminating
			state.ExpirySec = nowSec + uint32(grp.TerminatingTimeout.Duration.Seconds())
			s.groupActiveCounts[state.GroupIdx].Add(-1)
			s.groupTerminatingCounts[state.GroupIdx].Add(1)
		} else if (state.Flags & flagTerminating) == 0 {
			state.ExpirySec = nowSec + uint32(grp.EndConnectionTimeout.Duration.Seconds())
		}
	} else if (state.Flags & flagTerminating) == 0 {
		state.ExpirySec = nowSec + uint32(grp.EndConnectionTimeout.Duration.Seconds())
	}

	if !exists && s.outNewConn {
		isFirst := (state.Flags & flagReported) == 0
		state.Flags |= flagReported

		emitted = append(emitted, buildEnvelopeFromWindow(
			s.hashPlan,
			state,
			win,
			RecordNewConnection,
			isFirst,
		))
		s.metrics.OutputRecords.WithLabelValues(router, string(RecordNewConnection)).Inc()
		delete(sh.shortTerm, key)
	}

	sh.longTerm[key] = state
	sh.mu.Unlock()

	if s.outFlowLog {
		emitted = append(emitted, buildFlowLogEnvelope(in, key))
		s.metrics.OutputRecords.WithLabelValues(router, string(RecordFlowLog)).Inc()
	}

	return emitted, nil
}

func (s *Stage) counterEvent(msg *flowpb.FlowMessage, isDirAB bool, mode CounterMode, event string) {
	direction := "BA"
	if isDirAB {
		direction = "AB"
	}

	s.metrics.CounterEvents.WithLabelValues(
		routerLabel(msg),
		strconv.FormatUint(uint64(msg.Proto), 10),
		direction,
		string(mode),
		event,
	).Inc()
}

func directionCounterState(state *LongTermState, isDirAB bool) (uint8, *uint64, *uint64, *uint64, *uint64) {
	if isDirAB {
		return flagInitAB,
			&state.LastBytesAB,
			&state.LastPacketsAB,
			&state.LastStartNsAB,
			&state.LastEndNsAB
	}

	return flagInitBA,
		&state.LastBytesBA,
		&state.LastPacketsBA,
		&state.LastStartNsBA,
		&state.LastEndNsBA
}

func (s *Stage) computeDeltas(
	msg *flowpb.FlowMessage,
	state *LongTermState,
	exists bool,
	isDirAB bool,
	mode CounterMode,
	nonSynMode CumulativeNonSynMode,
	applySampling bool,
) (uint64, uint64, bool) {
	if mode == CounterModeDelta {
		b, p := msg.Bytes, msg.Packets
		if applySampling && msg.SamplingRate > 1 {
			b *= msg.SamplingRate
			p *= msg.SamplingRate
		}
		return b, p, true
	}

	initFlag, lastBytes, lastPkts, lastStart, lastEnd := directionCounterState(state, isDirAB)
	isFirstInDir := (state.Flags & initFlag) == 0

	countNewSinceStart := isFirstInDir &&
		s.cfg.CountNewFlowsSinceStart &&
		msg.TimeFlowStartNs > 0 &&
		msg.TimeFlowStartNs >= s.startCutoffNs

	if countNewSinceStart {
		nonSynMode = CumulativeNonSynModeCount
	}

	hasSYN := (msg.TcpFlags & tcpFlagSYN) != 0
	var deltaBytes, deltaPkts uint64

	if isFirstInDir {
		switch {
		case countNewSinceStart:
			deltaBytes = msg.Bytes
			deltaPkts = msg.Packets
			s.counterEvent(msg, isDirAB, mode, "count_new_flow_since_start")
		case !exists && hasSYN:
			deltaBytes = msg.Bytes
			deltaPkts = msg.Packets
			s.counterEvent(msg, isDirAB, mode, "count_syn")
		case nonSynMode == CumulativeNonSynModeCount:
			deltaBytes = msg.Bytes
			deltaPkts = msg.Packets
			s.counterEvent(msg, isDirAB, mode, "count_policy")
		default:
			s.counterEvent(msg, isDirAB, mode, "baseline")
		}

		state.Flags |= initFlag
		*lastBytes = msg.Bytes
		*lastPkts = msg.Packets

		if msg.TimeFlowStartNs > 0 {
			*lastStart = msg.TimeFlowStartNs
		}
		if msg.TimeFlowEndNs > 0 {
			*lastEnd = msg.TimeFlowEndNs
		}

		return deltaBytes, deltaPkts, true
	}

	msgStart := msg.TimeFlowStartNs
	msgEnd := msg.TimeFlowEndNs

	if msgEnd > 0 && *lastEnd > 0 {
		if msgEnd < *lastEnd {
			s.counterEvent(msg, isDirAB, mode, "stale_out_of_order")
			return 0, 0, false
		}

		if msgEnd == *lastEnd {
			updated := false

			if msg.Bytes > *lastBytes {
				deltaBytes = msg.Bytes - *lastBytes
				*lastBytes = msg.Bytes
				updated = true
			}
			if msg.Packets > *lastPkts {
				deltaPkts = msg.Packets - *lastPkts
				*lastPkts = msg.Packets
				updated = true
			}

			if updated {
				s.counterEvent(msg, isDirAB, mode, "same_end_update")
				if msgStart > 0 && (*lastStart == 0 || msgStart < *lastStart) {
					*lastStart = msgStart
				}
				return deltaBytes, deltaPkts, true
			}

			if msg.Bytes < *lastBytes || msg.Packets < *lastPkts {
				s.counterEvent(msg, isDirAB, mode, "same_end_lower")
			} else {
				s.counterEvent(msg, isDirAB, mode, "duplicate_same_end")
			}
			return 0, 0, false
		}

		if msgStart > 0 && msgStart > *lastEnd {
			s.counterEvent(msg, isDirAB, mode, "epoch_gap")
		}
	} else {
		s.counterEvent(msg, isDirAB, mode, "missing_time_end")
	}

	if msg.Bytes < *lastBytes {
		deltaBytes = msg.Bytes
		s.counterEvent(msg, isDirAB, mode, "reset_bytes")
	} else {
		deltaBytes = msg.Bytes - *lastBytes
	}

	if msg.Packets < *lastPkts {
		deltaPkts = msg.Packets
		s.counterEvent(msg, isDirAB, mode, "reset_packets")
	} else {
		deltaPkts = msg.Packets - *lastPkts
	}

	*lastBytes = msg.Bytes
	*lastPkts = msg.Packets

	if msgStart > 0 {
		*lastStart = msgStart
	}
	if msgEnd > 0 {
		*lastEnd = msgEnd
	}

	return deltaBytes, deltaPkts, true
}

func (s *Stage) sweepLoop() {
	defer s.wg.Done()

	ticker := time.NewTicker(s.cfg.SweepInterval.Duration)
	defer ticker.Stop()

	lastSave := time.Now()

	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			records := s.sweepOnce(uint32(now.Unix()), false, false)

			if s.asyncOut != nil {
				for _, r := range records {
					s.asyncOut <- r
				}
			}

			if s.cfg.StateFile != "" &&
				s.cfg.StateSaveInterval.Duration > 0 &&
				time.Since(lastSave) >= s.cfg.StateSaveInterval.Duration {
				if err := s.saveSnapshot(); err != nil {
					slog.Error("conntrack: periodic snapshot failed",
						slog.String("error", err.Error()),
					)
				}
				lastSave = time.Now()
			}
		}
	}
}

func (s *Stage) sweepOnce(nowSec uint32, forceAll bool, keepStateForSnapshot bool) []*enrich.FlowEnvelope {
	sweepStart := time.Now()
	defer func() {
		s.metrics.StageDuration.WithLabelValues("sweep").
			Observe(time.Since(sweepStart).Seconds())
	}()

	var out []*enrich.FlowEnvelope

	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()

		for key, state := range sh.longTerm {
			grp := &s.cfg.Scheduling[state.GroupIdx]
			isExpired := (forceAll && !keepStateForSnapshot) || nowSec >= state.ExpirySec
			isTerminating := (state.Flags & flagTerminating) != 0

			if isExpired {
				win, hasWin := sh.shortTerm[key]
				if !hasWin && state.LastMsg != nil {
					lastMsg := state.LastMsg
					if grp.RefreshIdleHeartbeatTimestamp {
						lastMsg = cloneFlowMsg(lastMsg)
						lastMsg.TimeReceivedNs = uint64(time.Now().UnixNano())
						state.LastMsg = lastMsg
					}
					win = &ShortTermWindow{LatestMsg: lastMsg, HashID: key}
					hasWin = true
				}

				if hasWin {
					if s.outEndConn {
						isFirst := (state.Flags & flagReported) == 0
						env := buildEnvelopeFromWindow(
							s.hashPlan,
							state,
							win,
							RecordEndConnection,
							isFirst,
						)
						out = append(out, env)
						s.metrics.OutputRecords.WithLabelValues(
							routerLabel(win.LatestMsg),
							string(RecordEndConnection),
						).Inc()
					}
					delete(sh.shortTerm, key)
				}

				delete(sh.longTerm, key)

				if isTerminating {
					s.groupTerminatingCounts[state.GroupIdx].Add(-1)
					s.metrics.EventsTotal.WithLabelValues("sweep", grp.Name, "end_fin").Inc()
				} else {
					s.groupActiveCounts[state.GroupIdx].Add(-1)
					s.metrics.EventsTotal.WithLabelValues("sweep", grp.Name, "end_timeout").Inc()
				}
				continue
			}

			snapshotFlush := forceAll && keepStateForSnapshot
			regularHeartbeat := !isTerminating && nowSec >= state.NextHbSec

			if snapshotFlush || regularHeartbeat {
				win, hasWin := sh.shortTerm[key]

				if snapshotFlush {
					if hasWin {
						if s.outHeartbt {
							isFirst := (state.Flags & flagReported) == 0
							state.Flags |= flagReported

							env := buildEnvelopeFromWindow(
								s.hashPlan,
								state,
								win,
								RecordHeartbeat,
								isFirst,
							)
							out = append(out, env)

							s.metrics.OutputRecords.WithLabelValues(
								routerLabel(win.LatestMsg),
								string(RecordHeartbeat),
							).Inc()
							s.metrics.EventsTotal.WithLabelValues(
								routerLabel(win.LatestMsg),
								grp.Name,
								"heartbeat",
							).Inc()
						}
						delete(sh.shortTerm, key)
					}

					sh.longTerm[key] = state
					continue
				}

				if regularHeartbeat {
					if hasWin {
						if s.outHeartbt {
							isFirst := (state.Flags & flagReported) == 0
							state.Flags |= flagReported

							env := buildEnvelopeFromWindow(
								s.hashPlan,
								state,
								win,
								RecordHeartbeat,
								isFirst,
							)
							out = append(out, env)

							s.metrics.OutputRecords.WithLabelValues(
								routerLabel(win.LatestMsg),
								string(RecordHeartbeat),
							).Inc()
							s.metrics.EventsTotal.WithLabelValues(
								routerLabel(win.LatestMsg),
								grp.Name,
								"heartbeat",
							).Inc()
						}

						delete(sh.shortTerm, key)
						state.NextHbSec = nowSec + uint32(grp.HeartbeatInterval.Duration.Seconds())
					} else if grp.IdleHeartbeatInterval.Duration > 0 && state.LastMsg != nil {
						if s.outHeartbt {
							lastMsg := state.LastMsg
							if grp.RefreshIdleHeartbeatTimestamp {
								lastMsg = cloneFlowMsg(lastMsg)
								lastMsg.TimeReceivedNs = uint64(time.Now().UnixNano())
								state.LastMsg = lastMsg
							}
							idleWin := &ShortTermWindow{
								LatestMsg: lastMsg,
								HashID:    key,
							}

							isFirst := (state.Flags & flagReported) == 0
							state.Flags |= flagReported

							env := buildEnvelopeFromWindow(
								s.hashPlan,
								state,
								idleWin,
								RecordHeartbeat,
								isFirst,
							)
							out = append(out, env)

							s.metrics.OutputRecords.WithLabelValues(
								routerLabel(idleWin.LatestMsg),
								string(RecordHeartbeat),
							).Inc()
							s.metrics.EventsTotal.WithLabelValues(
								routerLabel(idleWin.LatestMsg),
								grp.Name,
								"idle_heartbeat",
							).Inc()
						}

						state.NextHbSec = nowSec + uint32(grp.IdleHeartbeatInterval.Duration.Seconds())
					} else {
						state.NextHbSec = nowSec + uint32(grp.HeartbeatInterval.Duration.Seconds())
					}

					sh.longTerm[key] = state
				}
			}
		}

		sh.mu.Unlock()
	}

	var totalMem int64

	for i := range s.cfg.Scheduling {
		name := s.cfg.Scheduling[i].Name
		act := s.groupActiveCounts[i].Load()
		term := s.groupTerminatingCounts[i].Load()

		s.metrics.Connections.WithLabelValues(name, "active").Set(float64(act))
		s.metrics.Connections.WithLabelValues(name, "terminating").Set(float64(term))
		totalMem += act + term
	}

	s.metrics.MemoryConnections.Set(float64(totalMem))

	if len(out) > 0 {
		slog.Debug("conntrack: sweep emitted records",
			slog.Int("emitted", len(out)),
			slog.Duration("duration", time.Since(sweepStart)),
		)
	}

	return out
}

func (s *Stage) Flush(_ context.Context) ([]*enrich.FlowEnvelope, error) {
	return s.sweepOnce(
		uint32(time.Now().Unix()),
		true,
		s.cfg.StateFile != "",
	), nil
}

func (s *Stage) StopBackground() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		s.wg.Wait()
	})
	return nil
}

func (s *Stage) Close() error {
	_ = s.StopBackground()

	if err := s.saveSnapshot(); err != nil {
		slog.Error("conntrack: failed to save state snapshot",
			slog.String("error", err.Error()),
		)
	}

	return nil
}
