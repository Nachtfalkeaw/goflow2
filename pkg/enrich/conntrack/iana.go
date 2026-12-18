package conntrack

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const (
	protoBitTCP uint8 = 1 << 0
	protoBitUDP uint8 = 1 << 1
)

// 64-KB-Lookup-Tabelle im RAM.
// Ein Bit für TCP und ein Bit für UDP pro Port.
var ianaServerPorts [65536]uint8

func init() {
	tcpPorts := []uint16{
		20, 21, 22, 23, 25, 42, 43, 49, 53, 80, 88, 102, 110, 111, 113, 119, 123,
		135, 137, 138, 139, 143, 161, 162, 179, 194, 389, 443, 445, 464, 465, 502,
		512, 513, 514, 515, 530, 543, 544, 548, 554, 563, 587, 631, 636, 646, 853,
		873, 902, 989, 990, 992, 993, 995, 1080, 1194, 1433, 1434, 1521, 1723,
		1812, 1813, 1883, 2049, 2082, 2083, 2181, 2222, 2375, 2376, 2379, 2380,
		3000, 3128, 3260, 3268, 3269, 3306, 3389, 3690, 4369, 4444, 4505, 4506,
		5000, 5001, 5060, 5061, 5222, 5269, 5432, 5601, 5671, 5672, 5900, 5985,
		5986, 6379, 6443, 6514, 6667, 6697, 7001, 7002, 8000, 8008, 8080, 8081,
		8086, 8088, 8123, 8140, 8200, 8443, 8883, 8888, 9000, 9042, 9090, 9092,
		9093, 9100, 9200, 9300, 9418, 9440, 9443, 10000, 10050, 10051, 11211,
		15672, 27017, 27018, 27019, 50000,
	}

	udpPorts := []uint16{
		53, 67, 68, 69, 88, 111, 123, 137, 138, 161, 162, 389, 443, 464, 500,
		514, 520, 546, 547, 623, 631, 853, 1194, 1434, 1645, 1646, 1701, 1812,
		1813, 1900, 2049, 4500, 4789, 5060, 5061, 5353, 5355, 6081, 8125, 8472,
		51820,
	}

	for _, port := range tcpPorts {
		ianaServerPorts[port] |= protoBitTCP
	}

	for _, port := range udpPorts {
		ianaServerPorts[port] |= protoBitUDP
	}
}

func isIANAServerPort(proto uint32, port uint32) bool {
	if port == 0 || port > 65535 {
		return false
	}

	flags := ianaServerPorts[uint16(port)]
	if flags == 0 {
		return false
	}

	switch proto {
	case 6:
		return (flags & protoBitTCP) != 0
	case 17:
		return (flags & protoBitUDP) != 0
	default:
		return false
	}
}

type PortRange struct {
	Min uint16
	Max uint16
}

func parsePortSpec(raw string) ([]PortRange, error) {
	var out []PortRange

	for _, part := range strings.Split(raw, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}

		if strings.Contains(s, "-") {
			bounds := strings.SplitN(s, "-", 2)

			lo, errLo := strconv.ParseUint(
				strings.TrimSpace(bounds[0]),
				10,
				16,
			)
			hi, errHi := strconv.ParseUint(
				strings.TrimSpace(bounds[1]),
				10,
				16,
			)

			if errLo != nil ||
				errHi != nil ||
				lo == 0 ||
				lo > hi {
				return nil, fmt.Errorf("invalid port range %q", s)
			}

			out = append(out, PortRange{
				Min: uint16(lo),
				Max: uint16(hi),
			})
			continue
		}

		port, err := strconv.ParseUint(s, 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("invalid port %q", s)
		}

		out = append(out, PortRange{
			Min: uint16(port),
			Max: uint16(port),
		})
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("empty port specification")
	}

	return out, nil
}

func containsPrefix(prefixes []netip.Prefix, addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}

	addr = addr.Unmap()

	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}

	return false
}
