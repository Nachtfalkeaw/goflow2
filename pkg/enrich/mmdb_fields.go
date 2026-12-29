package enrich

// MMDBEndpoint contains the merged MMDB result for one endpoint.
// Pointer fields preserve the distinction between absent and zero values.
// Results are immutable after the MMDB stage returns.
type MMDBEndpoint struct {
	ASN            *uint32
	AsOrganization *string

	CityNames map[string]string

	ContinentCode      *string
	ContinentGeonameID *uint32
	ContinentNames     map[string]string

	CountryCode              *string
	CountryGeonameID         *uint32
	CountryIsInEuropeanUnion *bool
	CountryNames             map[string]string

	Latitude  *float64
	Longitude *float64

	// Each element represents one subdivision and its localized names.
	// The order supplied by the database is preserved.
	SubdivisionNames []map[string]string
}
