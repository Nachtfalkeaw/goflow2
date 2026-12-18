package enrich

import (
	"context"
	"log/slog"
	"sync"

	flowpb "github.com/netsampler/goflow2/v3/pb"
	"github.com/netsampler/goflow2/v3/producer"
	protoproducer "github.com/netsampler/goflow2/v3/producer/proto"
	"github.com/netsampler/goflow2/v3/transport"
)

type EnrichProducer struct {
	inner     producer.ProducerInterface
	chain     *Chain
	asyncSink chan *FlowEnvelope
	passDown  bool

	wg        sync.WaitGroup
	closeOnce sync.Once
}

func NewEnrichProducer(
	inner producer.ProducerInterface,
	chain *Chain,
	asyncSink chan *FlowEnvelope,
	passDown bool,
) *EnrichProducer {
	ep := &EnrichProducer{
		inner:     inner,
		chain:     chain,
		asyncSink: asyncSink,
		passDown:  passDown,
	}
	if asyncSink != nil {
		ep.wg.Add(1)
		go ep.asyncWorker()
	}
	return ep
}

func (ep *EnrichProducer) asyncWorker() {
	defer ep.wg.Done()
	ctx := context.Background()

	for env := range ep.asyncSink {
		if env == nil {
			continue
		}
		if _, err := ep.chain.ProcessFrom(ctx, 1, env); err != nil {
			slog.Error("enrich async chain error", slog.String("error", err.Error()))
		}
	}
}

func (ep *EnrichProducer) Produce(msg interface{}, args *producer.ProduceArgs) ([]producer.ProducerMessage, error) {
	return ep.produceWithPort(msg, args, 0)
}

func (ep *EnrichProducer) produceWithPort(msg interface{}, args *producer.ProduceArgs, localPort uint16) ([]producer.ProducerMessage, error) {
	msgs, err := ep.inner.Produce(msg, args)
	if err != nil || len(msgs) == 0 || ep.chain == nil || ep.chain.IsEmpty() {
		return msgs, err
	}

	ctx := context.Background()
	for _, pm := range msgs {
		var fmsg *flowpb.FlowMessage
		switch v := pm.(type) {
		case *protoproducer.ProtoProducerMessage:
			if v != nil {
				fmsg = &v.FlowMessage
			}
		case *flowpb.FlowMessage:
			fmsg = v
		}
		if fmsg == nil {
			continue
		}
		env := &FlowEnvelope{Msg: fmsg, LocalPort: localPort}
		if _, procErr := ep.chain.Process(ctx, env); procErr != nil {
			slog.Error("enrich chain error", slog.String("error", procErr.Error()))
		}
	}

	if !ep.passDown {
		ep.inner.Commit(msgs)
		return nil, nil
	}
	return msgs, nil
}

func (ep *EnrichProducer) Commit(msgs []producer.ProducerMessage) {
	ep.inner.Commit(msgs)
}

func (ep *EnrichProducer) Close() {
	ep.closeOnce.Do(func() {
		ctx := context.Background()

		if ep.chain != nil {
			if err := ep.chain.StopBackground(); err != nil {
				slog.Error("enrich chain stop background error", slog.String("error", err.Error()))
			}
		}

		if ep.asyncSink != nil {
			close(ep.asyncSink)
			ep.wg.Wait()
		}

		if ep.chain != nil {
			if err := ep.chain.Flush(ctx); err != nil {
				slog.Error("enrich chain flush error", slog.String("error", err.Error()))
			}
			if err := ep.chain.Close(); err != nil {
				slog.Error("enrich chain close error", slog.String("error", err.Error()))
			}
		}

		ep.inner.Close()
	})
}

type NoneTransport struct{}

func (n *NoneTransport) Prepare() error { return nil }

func (n *NoneTransport) Init() error            { return nil }
func (n *NoneTransport) Send(_, _ []byte) error { return nil }
func (n *NoneTransport) Close() error           { return nil }

func init() {
	transport.RegisterTransportDriver("none", &NoneTransport{})
}

type portTaggedProducer struct {
	inner producer.ProducerInterface
	port  uint16
}

func WrapPortProducer(inner producer.ProducerInterface, port int) producer.ProducerInterface {
	if port <= 0 {
		return inner
	}
	if ep, ok := inner.(*EnrichProducer); ok {
		return &portTaggedProducer{inner: ep, port: uint16(port)}
	}
	return inner
}

func (p *portTaggedProducer) Produce(msg interface{}, args *producer.ProduceArgs) ([]producer.ProducerMessage, error) {
	if ep, ok := p.inner.(*EnrichProducer); ok {
		return ep.produceWithPort(msg, args, p.port)
	}
	return p.inner.Produce(msg, args)
}

func (p *portTaggedProducer) Commit(msgs []producer.ProducerMessage) { p.inner.Commit(msgs) }
func (p *portTaggedProducer) Close()                                 { p.inner.Close() }
