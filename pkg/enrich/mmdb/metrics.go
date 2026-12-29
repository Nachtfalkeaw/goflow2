package mmdb

import (
	"sync"

	"github.com/netsampler/goflow2/v3/pkg/enrich"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

type Metrics struct {
	InputRecords           *prometheus.CounterVec
	EndpointAddresses      *prometheus.CounterVec
	DatabaseLookups        *prometheus.CounterVec
	DatabaseSkips          *prometheus.CounterVec
	DatabaseLookupDuration *prometheus.HistogramVec
	OutputEndpoints        *prometheus.CounterVec
	OutputFields           *prometheus.CounterVec
}

var (
	mmdbMetricsOnce sync.Once
	mmdbMetricsInst *Metrics
)

func getMetrics() *Metrics {
	mmdbMetricsOnce.Do(func() {
		mmdbMetricsInst = &Metrics{
			InputRecords: promauto.NewCounterVec(
				prometheus.CounterOpts{
					Name: "goflow2_mmdb_input_records_total",
					Help: "Records entering the MMDB stage by record type and action. Enrich means eligible, not necessarily successful.",
				},
				[]string{"record_type", "action"},
			),

			EndpointAddresses: promauto.NewCounterVec(
				prometheus.CounterOpts{
					Name: "goflow2_mmdb_endpoint_addresses_total",
					Help: "Endpoint address classifications for records eligible for MMDB enrichment.",
				},
				[]string{"endpoint", "status"},
			),

			DatabaseLookups: promauto.NewCounterVec(
				prometheus.CounterOpts{
					Name: "goflow2_mmdb_database_lookups_total",
					Help: "Actual MMDB lookup attempts by database, profile, endpoint and result.",
				},
				[]string{"database", "profile", "endpoint", "result"},
			),

			DatabaseSkips: promauto.NewCounterVec(
				prometheus.CounterOpts{
					Name: "goflow2_mmdb_database_skips_total",
					Help: "MMDB lookups skipped by database policy.",
				},
				[]string{"database", "profile", "endpoint", "reason"},
			),

			DatabaseLookupDuration: promauto.NewHistogramVec(
				prometheus.HistogramOpts{
					Name: "goflow2_mmdb_database_lookup_duration_seconds",
					Help: "Duration of MMDB LookupNetwork calls, including record decoding.",
					Buckets: []float64{
						0.000001,
						0.000005,
						0.00001,
						0.000025,
						0.00005,
						0.0001,
						0.00025,
						0.001,
						0.005,
					},
				},
				[]string{"database", "profile"},
			),

			OutputEndpoints: promauto.NewCounterVec(
				prometheus.CounterOpts{
					Name: "goflow2_mmdb_output_endpoints_total",
					Help: "Endpoint results emitted by the MMDB stage after all databases are merged. Does not confirm ClickHouse persistence.",
				},
				[]string{"endpoint", "result"},
			),

			OutputFields: promauto.NewCounterVec(
				prometheus.CounterOpts{
					Name: "goflow2_mmdb_output_fields_total",
					Help: "Present MMDB result fields emitted after all databases are merged. Scalars count as present even when false or zero.",
				},
				[]string{"endpoint", "field"},
			),
		}
	})

	return mmdbMetricsInst
}

// initializeDatabase exposes zero-valued lookup and skip counters even
// before the first matching flow has arrived.
func (m *Metrics) initializeDatabase(path string, profile Profile) {
	for _, endpoint := range []string{"src", "dst"} {
		for _, result := range []string{"hit", "miss", "error"} {
			m.DatabaseLookups.WithLabelValues(
				path,
				string(profile),
				endpoint,
				result,
			)
		}

		m.DatabaseSkips.WithLabelValues(
			path,
			string(profile),
			endpoint,
			"private_ip",
		)
	}

	m.DatabaseLookupDuration.WithLabelValues(path, string(profile))
}

// observeOutput counts fields on the final merged endpoint.
// It is called only for records successfully emitted by this stage.
func (m *Metrics) observeOutput(endpoint string, e *enrich.MMDBEndpoint) {
	hasData := false

	count := func(field string, present bool) {
		if !present {
			return
		}
		hasData = true
		m.OutputFields.WithLabelValues(endpoint, field).Inc()
	}

	if e != nil {
		count("asn", e.ASN != nil)
		count("as_organization", e.AsOrganization != nil)
		count("city_names", len(e.CityNames) > 0)

		count("continent_code", e.ContinentCode != nil)
		count("continent_geoname_id", e.ContinentGeonameID != nil)
		count("continent_names", len(e.ContinentNames) > 0)

		count("country_code", e.CountryCode != nil)
		count("country_geoname_id", e.CountryGeonameID != nil)
		count("country_is_in_european_union", e.CountryIsInEuropeanUnion != nil)
		count("country_names", len(e.CountryNames) > 0)

		count("latitude", e.Latitude != nil)
		count("longitude", e.Longitude != nil)

		hasSubdivisionNames := false
		for _, names := range e.SubdivisionNames {
			if len(names) > 0 {
				hasSubdivisionNames = true
				break
			}
		}
		count("subdivision_names", hasSubdivisionNames)
	}

	result := "empty"
	if hasData {
		result = "with_data"
	}

	m.OutputEndpoints.WithLabelValues(endpoint, result).Inc()
}
