package clickhouse

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	flowpb "github.com/netsampler/goflow2/v3/pb"
	"github.com/netsampler/goflow2/v3/pkg/enrich"
)

type columnExtractor func(env *enrich.FlowEnvelope) (any, bool)

type compiledColumn struct {
	name      string
	dbType    string
	extractor columnExtractor
}

func normalizeColName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.ReplaceAll(s, "_", "")
	return s
}

func ipSliceToNetIP(b []byte) net.IP {
	if len(b) == 4 {
		return net.IPv4(b[0], b[1], b[2], b[3]).To4()
	}
	if len(b) == 16 {
		ip := net.IP(b)
		if v4 := ip.To4(); v4 != nil {
			return v4
		}
		return ip
	}
	return net.IPv4zero.To4()
}

func netipToNetIP(addr netip.Addr) net.IP {
	if !addr.IsValid() {
		return net.IPv4zero.To4()
	}
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		return net.IPv4(b[0], b[1], b[2], b[3]).To4()
	}
	b := addr.As16()
	return net.IP(b[:])
}

func formatIPForColumn(ip net.IP, _ string, allowStringConv bool) any {
	if allowStringConv {
		return ip.String()
	}
	return ip
}

func formatTimestampForColumn(ns uint64, dbType string, allowConv bool) any {
	if strings.Contains(dbType, "DATETIME") && allowConv {
		return time.Unix(0, int64(ns)).UTC()
	}
	return ns
}

func buildColumnExtractor(colName, dbType string, cfg *Config) columnExtractor {
	norm := normalizeColName(colName)
	upperType := strings.ToUpper(dbType)

	switch norm {
	case "type":
		if !strings.Contains(upperType, "INT") && cfg.ConvertEnumsAndNumbersToStrings {
			return func(e *enrich.FlowEnvelope) (any, bool) {
				return e.Msg.Type.String(), true
			}
		}
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint8(e.Msg.Type), false
		}

	case "timereceivedns":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return formatTimestampForColumn(
				e.Msg.TimeReceivedNs,
				upperType,
				cfg.ConvertEnumsAndNumbersToStrings,
			), false
		}

	case "timeflowstartns":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return formatTimestampForColumn(
				e.Msg.TimeFlowStartNs,
				upperType,
				cfg.ConvertEnumsAndNumbersToStrings,
			), false
		}

	case "timeflowendns":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return formatTimestampForColumn(
				e.Msg.TimeFlowEndNs,
				upperType,
				cfg.ConvertEnumsAndNumbersToStrings,
			), false
		}

	case "sequencenum":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.Msg.SequenceNum, false
		}

	case "samplingrate":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.Msg.SamplingRate, false
		}

	case "sampleraddress":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return formatIPForColumn(
				ipSliceToNetIP(e.Msg.SamplerAddress),
				upperType,
				cfg.ConvertEnumsAndNumbersToStrings,
			), false
		}

	case "srcaddr":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return formatIPForColumn(
				ipSliceToNetIP(e.Msg.SrcAddr),
				upperType,
				cfg.ConvertEnumsAndNumbersToStrings,
			), false
		}

	case "dstaddr":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return formatIPForColumn(
				ipSliceToNetIP(e.Msg.DstAddr),
				upperType,
				cfg.ConvertEnumsAndNumbersToStrings,
			), false
		}
	}

	return buildColumnExtractorPart2(colName, norm, upperType, cfg)
}

func buildColumnExtractorPart2(
	colName string,
	norm string,
	upperType string,
	cfg *Config,
) columnExtractor {
	_ = flowpb.FlowMessage{}

	switch norm {
	case "bytes":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.Msg.Bytes, false
		}

	case "packets":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.Msg.Packets, false
		}

	case "srcport":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint16(e.Msg.SrcPort), false
		}

	case "dstport":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint16(e.Msg.DstPort), false
		}

	case "proto":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint8(e.Msg.Proto), false
		}

	case "etype":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint16(e.Msg.Etype), false
		}

	case "tcpflagslist":
		if strings.Contains(upperType, "STRING") {
			return func(e *enrich.FlowEnvelope) (any, bool) {
				if len(e.TCPFlagsList) == 0 {
					return "", false
				}

				parts := make([]string, len(e.TCPFlagsList))
				for i, v := range e.TCPFlagsList {
					parts[i] = strconv.FormatUint(uint64(v), 10)
				}

				return strings.Join(parts, ","), true
			}
		}

		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.TCPFlagsList, false
		}

	case "tcpflags":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint8(e.Msg.TcpFlags), false
		}

	case "inif":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.Msg.InIf, false
		}

	case "outif":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.Msg.OutIf, false
		}

	case "srcmac":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.Msg.SrcMac, false
		}

	case "dstmac":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.Msg.DstMac, false
		}

	case "vlanid":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint16(e.Msg.VlanId), false
		}

	case "srcvlan":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint16(e.Msg.SrcVlan), false
		}

	case "dstvlan":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint16(e.Msg.DstVlan), false
		}

	case "iptos":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint8(e.Msg.IpTos), false
		}

	case "ipttl":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint8(e.Msg.IpTtl), false
		}

	case "srcas":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.Msg.SrcAs, false
		}

	case "dstas":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.Msg.DstAs, false
		}

	case "srcnet":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint8(e.Msg.SrcNet), false
		}

	case "dstnet":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return uint8(e.Msg.DstNet), false
		}

	case "nexthop":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return formatIPForColumn(
				ipSliceToNetIP(e.Msg.NextHop),
				upperType,
				cfg.ConvertEnumsAndNumbersToStrings,
			), false
		}

	case "bgpnexthop":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return formatIPForColumn(
				ipSliceToNetIP(e.Msg.BgpNextHop),
				upperType,
				cfg.ConvertEnumsAndNumbersToStrings,
			), false
		}

	case "hashid":
		if strings.Contains(upperType, "FIXEDSTRING") {
			return func(e *enrich.FlowEnvelope) (any, bool) {
				return e.HashID, false
			}
		}

		if strings.Contains(upperType, "STRING") &&
			cfg.ConvertEnumsAndNumbersToStrings {
			return func(e *enrich.FlowEnvelope) (any, bool) {
				return hex.EncodeToString(e.HashID[:]), true
			}
		}

		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.HashID[:], false
		}

	case "recordtype":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.RecordType, false
		}

	case "isfirst":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.IsFirst, false
		}

	case "swapmethod":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			if e.Extra != nil {
				if value, ok := e.Extra["_swapMethod"]; ok && value != nil {
					return value, false
				}
			}
			return "first_seen", false
		}

	case "communicationrulename":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			if e.Extra != nil {
				if value, ok := e.Extra["_communicationRuleName"]; ok && value != nil {
					return value, false
				}
			}
			return "", false
		}

	case "communicationruleskipcandidates":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			if e.Extra != nil {
				if value, ok := e.Extra["_communicationRuleSkipCandidates"]; ok && value != nil {
					return value, false
				}
			}
			return "", false
		}

	case "srcaddrab":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return formatIPForColumn(
				netipToNetIP(e.SrcAddrAB),
				upperType,
				cfg.ConvertEnumsAndNumbersToStrings,
			), false
		}

	case "dstaddrab":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return formatIPForColumn(
				netipToNetIP(e.DstAddrAB),
				upperType,
				cfg.ConvertEnumsAndNumbersToStrings,
			), false
		}

	case "srcportab":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.SrcPortAB, false
		}

	case "dstportab":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.DstPortAB, false
		}

	case "bytestotaldelta":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.BytesABDelta + e.BytesBADelta, false
		}

	case "packetstotaldelta":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.PacketsABDelta + e.PacketsBADelta, false
		}

	case "numflowlogs":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			if !e.HasConnTrack && e.NumFlowLogs == 0 {
				return uint32(1), false
			}
			return e.NumFlowLogs, false
		}

	case "bytesabdelta", "bytesab":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.BytesABDelta, false
		}

	case "bytesbadelta", "bytesba":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.BytesBADelta, false
		}

	case "packetsabdelta", "packetsab":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.PacketsABDelta, false
		}

	case "packetsbadelta", "packetsba":
		return func(e *enrich.FlowEnvelope) (any, bool) {
			return e.PacketsBADelta, false
		}

	default:
		return func(e *enrich.FlowEnvelope) (any, bool) {
			if e.Extra != nil {
				if value, ok := e.Extra[colName]; ok && value != nil {
					return convertExtraValue(value, upperType, cfg)
				}
			}
			return nil, false
		}
	}
}

func convertExtraValue(
	value any,
	upperType string,
	cfg *Config,
) (any, bool) {
	if strings.Contains(upperType, "STRING") &&
		cfg.ConvertEnumsAndNumbersToStrings {
		if _, ok := value.(string); !ok {
			return fmt.Sprintf("%v", value), true
		}
	}

	if strings.Contains(upperType, "IP") &&
		cfg.ConvertStringsToIPs {
		if valueString, ok := value.(string); ok {
			if ip := net.ParseIP(valueString); ip != nil {
				return ip, true
			}
			return net.IPv4zero.To4(), true
		}
	}

	return value, false
}

type knownFieldSpec struct {
	name   string
	goType string
}

func allKnownEnvelopeFields() []knownFieldSpec {
	return []knownFieldSpec{
		{"Type", "uint8"},
		{"TimeReceivedNs", "uint64"},
		{"SequenceNum", "uint32"},
		{"SamplingRate", "uint64"},
		{"SamplerAddress", "net.IP"},
		{"TimeFlowStartNs", "uint64"},
		{"TimeFlowEndNs", "uint64"},
		{"Bytes", "uint64"},
		{"Packets", "uint64"},
		{"Bytes_AB_delta", "uint64"},
		{"Bytes_BA_delta", "uint64"},
		{"Bytes_total_delta", "uint64"},
		{"Packets_AB_delta", "uint64"},
		{"Packets_BA_delta", "uint64"},
		{"Packets_total_delta", "uint64"},
		{"NumFlowLogs", "uint32"},
		{"SrcAddr", "net.IP"},
		{"DstAddr", "net.IP"},
		{"Etype", "uint16"},
		{"Proto", "uint8"},
		{"SrcPort", "uint16"},
		{"DstPort", "uint16"},
		{"IcmpType", "uint8"},
		{"IcmpCode", "uint8"},
		{"InIf", "uint32"},
		{"OutIf", "uint32"},
		{"SrcMac", "uint64"},
		{"DstMac", "uint64"},
		{"VlanId", "uint32"},
		{"SrcVlan", "uint32"},
		{"DstVlan", "uint32"},
		{"IpTos", "uint8"},
		{"IpTtl", "uint8"},
		{"TcpFlags", "uint8"},
		{"TcpFlagsList", "[]uint8"},
		{"SrcAs", "uint32"},
		{"DstAs", "uint32"},
		{"SrcNet", "uint8"},
		{"DstNet", "uint8"},
		{"NextHop", "net.IP"},
		{"BgpNextHop", "net.IP"},
		{"_HashId", "[16]byte"},
		{"_RecordType", "string"},
		{"_IsFirst", "bool"},
		{"_swapMethod", "string"},
		{"_communicationRuleName", "string"},
		{"_communicationRuleSkipCandidates", "string"},
	}
}

func classifyColumnMapping(
	colName string,
	dbType string,
	cfg *Config,
) (status string, goType string, include bool) {
	norm := normalizeColName(colName)
	upperType := strings.ToUpper(dbType)

	var spec *knownFieldSpec
	fields := allKnownEnvelopeFields()

	for i := range fields {
		if normalizeColName(fields[i].name) == norm {
			spec = &fields[i]
			break
		}
	}

	if spec == nil {
		return "", "", false
	}

	switch norm {
	case "timereceivedns", "timeflowstartns", "timeflowendns":
		if strings.Contains(upperType, "DATETIME") {
			if cfg.ConvertEnumsAndNumbersToStrings {
				return "converted", spec.goType, true
			}
			return "clickhouse_type_mismatch", spec.goType, true
		}

	case "sampleraddress", "srcaddr", "dstaddr", "nexthop", "bgpnexthop":
		if strings.Contains(upperType, "STRING") {
			if cfg.ConvertEnumsAndNumbersToStrings {
				return "converted", spec.goType, true
			}
			return "clickhouse_type_mismatch", spec.goType, true
		}

	case "type":
		if strings.Contains(upperType, "STRING") {
			if cfg.ConvertEnumsAndNumbersToStrings {
				return "converted", spec.goType, true
			}
			return "clickhouse_type_mismatch", spec.goType, true
		}

	case "hashid":
		if strings.Contains(upperType, "FIXEDSTRING") {
			return "unchanged", spec.goType, true
		}

		if strings.Contains(upperType, "STRING") {
			if cfg.ConvertEnumsAndNumbersToStrings {
				return "converted", spec.goType, true
			}
			return "clickhouse_type_mismatch", spec.goType, true
		}
	}

	return "unchanged", spec.goType, true
}
