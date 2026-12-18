package enrich

import (
	"context"
	"net/netip"

	flowpb "github.com/netsampler/goflow2/v3/pb"
)

// FlowEnvelope ums alle goflow2 Felder und ergaenzt ConnTrack + Enricher-Felder.
type FlowEnvelope struct {
	Msg       *flowpb.FlowMessage
	LocalPort uint16

	HasConnTrack bool
	HashID       [16]byte
	RecordType   string
	IsFirst      bool

	SrcAddrAB netip.Addr
	DstAddrAB netip.Addr
	SrcPortAB uint16
	DstPortAB uint16

	BytesABDelta   uint64
	BytesBADelta   uint64
	PacketsABDelta uint64
	PacketsBADelta uint64
	NumFlowLogs    uint32
	TCPFlagsList   []uint8

	Extra map[string]any
}

func (e *FlowEnvelope) CloneShallow() *FlowEnvelope {
	cpEnv := *e
	if e.Msg != nil {
		cpMsg := *e.Msg
		cpEnv.Msg = &cpMsg
	}
	if e.Extra != nil {
		cpEnv.Extra = make(map[string]any, len(e.Extra))
		for k, v := range e.Extra {
			cpEnv.Extra[k] = v
		}
	}
	return &cpEnv
}

type Enricher interface {
	Name() string
	Process(ctx context.Context, in *FlowEnvelope) ([]*FlowEnvelope, error)
	Flush(ctx context.Context) ([]*FlowEnvelope, error)
	Close() error
}

type BackgroundStopper interface {
	StopBackground() error
}

type Chain struct {
	stages []Enricher
}

func NewChain(stages ...Enricher) *Chain {
	filtered := make([]Enricher, 0, len(stages))
	for _, s := range stages {
		if s != nil {
			filtered = append(filtered, s)
		}
	}
	return &Chain{stages: filtered}
}

func (c *Chain) IsEmpty() bool {
	return len(c.stages) == 0
}

func (c *Chain) Process(ctx context.Context, in *FlowEnvelope) ([]*FlowEnvelope, error) {
	return c.ProcessFrom(ctx, 0, in)
}

func (c *Chain) ProcessFrom(ctx context.Context, startIdx int, in *FlowEnvelope) ([]*FlowEnvelope, error) {
	current := []*FlowEnvelope{in}
	for i := startIdx; i < len(c.stages); i++ {
		stage := c.stages[i]
		if len(current) == 0 {
			break
		}
		var next []*FlowEnvelope
		for _, item := range current {
			out, err := stage.Process(ctx, item)
			if err != nil {
				return nil, err
			}
			next = append(next, out...)
		}
		current = next
	}
	return current, nil
}

func (c *Chain) Flush(ctx context.Context) error {
	var pending []*FlowEnvelope
	for _, stage := range c.stages {
		var next []*FlowEnvelope
		for _, item := range pending {
			out, err := stage.Process(ctx, item)
			if err != nil {
				return err
			}
			next = append(next, out...)
		}
		flushed, err := stage.Flush(ctx)
		if err != nil {
			return err
		}
		next = append(next, flushed...)
		pending = next
	}
	return nil
}

func (c *Chain) StopBackground() error {
	var firstErr error
	for _, stage := range c.stages {
		if stopper, ok := stage.(BackgroundStopper); ok {
			if err := stopper.StopBackground(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func (c *Chain) Close() error {
	var firstErr error
	for _, stage := range c.stages {
		if err := stage.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
