package mmdb

import "github.com/netsampler/goflow2/v3/pkg/enrich"

type cityRecord struct {
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`

	Continent struct {
		Code      *string           `maxminddb:"code"`
		GeonameID *uint32           `maxminddb:"geoname_id"`
		Names     map[string]string `maxminddb:"names"`
	} `maxminddb:"continent"`

	Country struct {
		ISOCode           *string           `maxminddb:"iso_code"`
		GeonameID         *uint32           `maxminddb:"geoname_id"`
		IsInEuropeanUnion *bool             `maxminddb:"is_in_european_union"`
		Names             map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`

	Location struct {
		Latitude  *float64 `maxminddb:"latitude"`
		Longitude *float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`

	Subdivisions []subdivisionRecord `maxminddb:"subdivisions"`
}

type subdivisionRecord struct {
	Names map[string]string `maxminddb:"names"`
}

type asnRecord struct {
	Number       *uint32 `maxminddb:"autonomous_system_number"`
	Organization *string `maxminddb:"autonomous_system_organization"`
}

// mergeValue preserves the first present value, including false and zero.
func mergeValue[T any](dst **T, src *T) {
	if *dst == nil && src != nil {
		*dst = src
	}
}

// englishNames creates an independent map containing only English.
// Missing or empty English names do not fall back to another language.
func englishNames(src map[string]string) map[string]string {
	name, exists := src["en"]
	if !exists || name == "" {
		return nil
	}

	return map[string]string{
		"en": name,
	}
}

// mergeNames fills a missing English name without replacing an existing one.
// Other language keys from the database are never copied.
func mergeNames(dst *map[string]string, src map[string]string) {
	name, exists := src["en"]
	if !exists || name == "" {
		return
	}

	if *dst == nil {
		*dst = map[string]string{
			"en": name,
		}
		return
	}

	if existing, exists := (*dst)["en"]; !exists || existing == "" {
		(*dst)["en"] = name
	}
}

func (r *cityRecord) mergeInto(dst *enrich.MMDBEndpoint) {
	if r == nil || dst == nil {
		return
	}

	mergeNames(&dst.CityNames, r.City.Names)

	mergeValue(&dst.ContinentCode, r.Continent.Code)
	mergeValue(&dst.ContinentGeonameID, r.Continent.GeonameID)
	mergeNames(&dst.ContinentNames, r.Continent.Names)

	mergeValue(&dst.CountryCode, r.Country.ISOCode)
	mergeValue(&dst.CountryGeonameID, r.Country.GeonameID)
	mergeValue(&dst.CountryIsInEuropeanUnion, r.Country.IsInEuropeanUnion)
	mergeNames(&dst.CountryNames, r.Country.Names)

	mergeValue(&dst.Latitude, r.Location.Latitude)
	mergeValue(&dst.Longitude, r.Location.Longitude)

	// Subdivisions are one ordered unit. Do not combine administrative
	// hierarchies from different databases.
	if dst.SubdivisionNames == nil && r.Subdivisions != nil {
		dst.SubdivisionNames = make([]map[string]string, len(r.Subdivisions))

		for i := range r.Subdivisions {
			names := englishNames(r.Subdivisions[i].Names)
			if names == nil {
				// Preserve the subdivision position with an empty map.
				names = map[string]string{}
			}
			dst.SubdivisionNames[i] = names
		}
	}
}

func (r *asnRecord) mergeInto(dst *enrich.MMDBEndpoint) {
	if r == nil || dst == nil {
		return
	}

	mergeValue(&dst.ASN, r.Number)
	mergeValue(&dst.AsOrganization, r.Organization)
}
