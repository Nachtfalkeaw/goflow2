package clickhouse

import (
	"strconv"
	"strings"

	"github.com/netsampler/goflow2/v3/pkg/enrich"
)

type mmdbValueExtractor func(endpoint *enrich.MMDBEndpoint) any

type mmdbFieldSpec struct {
	suffix    string
	goType    string
	dbType    string
	extractor mmdbValueExtractor
}

func mmdbPointerValue[T any](value *T) any {
	if value == nil {
		return nil
	}
	return *value
}

// Return the English value only, never a localized map or JSON.
func mmdbEnglishValue(names map[string]string) any {
	value := names["en"]
	if value == "" {
		return nil
	}
	return value
}

// Preserve the administrative hierarchy and its order.
// A missing English name is represented by an empty string at that position.
func mmdbEnglishSubdivisions(names []map[string]string) []string {
	values := make([]string, len(names))
	for i := range names {
		values[i] = names[i]["en"]
	}
	return values
}

var mmdbFieldSpecs = []mmdbFieldSpec{
	{
		suffix: "AsOrganization",
		goType: "string",
		dbType: "STRING",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbPointerValue(e.AsOrganization)
		},
	},
	{
		suffix: "CityNames",
		goType: "string",
		dbType: "STRING",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbEnglishValue(e.CityNames)
		},
	},
	{
		suffix: "ContinentCode",
		goType: "string",
		dbType: "STRING",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbPointerValue(e.ContinentCode)
		},
	},
	{
		suffix: "ContinentGeonameID",
		goType: "uint32",
		dbType: "UINT32",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbPointerValue(e.ContinentGeonameID)
		},
	},
	{
		suffix: "ContinentNames",
		goType: "string",
		dbType: "STRING",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbEnglishValue(e.ContinentNames)
		},
	},
	{
		suffix: "CountryCode",
		goType: "string",
		dbType: "STRING",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbPointerValue(e.CountryCode)
		},
	},
	{
		suffix: "CountryGeonameID",
		goType: "uint32",
		dbType: "UINT32",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbPointerValue(e.CountryGeonameID)
		},
	},
	{
		suffix: "CountryIsInEuropeanUnion",
		goType: "bool",
		dbType: "BOOL",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbPointerValue(e.CountryIsInEuropeanUnion)
		},
	},
	{
		suffix: "CountryNames",
		goType: "string",
		dbType: "STRING",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbEnglishValue(e.CountryNames)
		},
	},
	{
		suffix: "Latitude",
		goType: "float64",
		dbType: "FLOAT64",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbPointerValue(e.Latitude)
		},
	},
	{
		suffix: "Longitude",
		goType: "float64",
		dbType: "FLOAT64",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbPointerValue(e.Longitude)
		},
	},
	{
		suffix: "SubdivisionNames",
		goType: "[]string",
		dbType: "ARRAY(STRING)",
		extractor: func(e *enrich.MMDBEndpoint) any {
			return mmdbEnglishSubdivisions(e.SubdivisionNames)
		},
	},
}

func findMMDBField(norm string) (*mmdbFieldSpec, bool) {
	var suffix string
	var source bool

	switch {
	case strings.HasPrefix(norm, "src"):
		suffix = strings.TrimPrefix(norm, "src")
		source = true
	case strings.HasPrefix(norm, "dst"):
		suffix = strings.TrimPrefix(norm, "dst")
	default:
		return nil, false
	}

	for i := range mmdbFieldSpecs {
		if normalizeColName(mmdbFieldSpecs[i].suffix) == suffix {
			return &mmdbFieldSpecs[i], source
		}
	}

	return nil, false
}

func compactMMDBType(dbType string) string {
	return strings.ReplaceAll(strings.ToUpper(dbType), " ", "")
}

func unwrapMMDBScalarType(dbType string) string {
	result := compactMMDBType(dbType)

	for {
		switch {
		case strings.HasPrefix(result, "NULLABLE(") &&
			strings.HasSuffix(result, ")"):
			result = result[len("NULLABLE(") : len(result)-1]
		case strings.HasPrefix(result, "LOWCARDINALITY(") &&
			strings.HasSuffix(result, ")"):
			result = result[len("LOWCARDINALITY(") : len(result)-1]
		default:
			return result
		}
	}
}

// Defaults for missing enrichment depend on the actual column type.
func mmdbCollectionDefault(spec *mmdbFieldSpec, dbType string) any {
	actual := unwrapMMDBScalarType(dbType)

	if actual == "ARRAY(STRING)" && spec.goType == "[]string" {
		return []string{}
	}

	if actual == "STRING" &&
		!strings.Contains(compactMMDBType(dbType), "NULLABLE(") {
		return ""
	}

	return nil
}

func convertMMDBValue(
	value any,
	spec *mmdbFieldSpec,
	dbType string,
	cfg *Config,
) (any, bool) {
	if value == nil {
		return mmdbCollectionDefault(spec, dbType), false
	}

	actual := unwrapMMDBScalarType(dbType)

	switch v := value.(type) {
	case []string:
		if actual == "STRING" {
			// Plain English text, never JSON.
			nonEmpty := make([]string, 0, len(v))
			for _, name := range v {
				if name != "" {
					nonEmpty = append(nonEmpty, name)
				}
			}
			if len(nonEmpty) == 0 {
				return mmdbCollectionDefault(spec, dbType), false
			}
			return strings.Join(nonEmpty, ", "), true
		}
		return v, false

	case uint32:
		if actual == "STRING" && cfg.ConvertEnumsAndNumbersToStrings {
			return strconv.FormatUint(uint64(v), 10), true
		}
		return v, false

	case float64:
		if actual == "STRING" && cfg.ConvertEnumsAndNumbersToStrings {
			return strconv.FormatFloat(v, 'g', -1, 64), true
		}
		return v, false

	case bool:
		if actual == "UINT8" {
			if v {
				return uint8(1), true
			}
			return uint8(0), true
		}
		if actual == "STRING" && cfg.ConvertEnumsAndNumbersToStrings {
			return strconv.FormatBool(v), true
		}
		return v, false

	default:
		return value, false
	}
}

func buildMMDBColumnExtractor(
	norm string,
	dbType string,
	cfg *Config,
) columnExtractor {
	spec, source := findMMDBField(norm)
	if spec == nil {
		return nil
	}

	return func(env *enrich.FlowEnvelope) (any, bool) {
		if env == nil || isFlowLog(env) {
			return mmdbCollectionDefault(spec, dbType), false
		}

		endpoint := env.DstMMDB
		if source {
			endpoint = env.SrcMMDB
		}
		if endpoint == nil {
			return mmdbCollectionDefault(spec, dbType), false
		}

		return convertMMDBValue(
			spec.extractor(endpoint),
			spec,
			dbType,
			cfg,
		)
	}
}

func allKnownMMDBFields() []knownFieldSpec {
	fields := make([]knownFieldSpec, 0, len(mmdbFieldSpecs)*2)

	for _, prefix := range []string{"Src", "Dst"} {
		for i := range mmdbFieldSpecs {
			fields = append(fields, knownFieldSpec{
				name:   prefix + mmdbFieldSpecs[i].suffix,
				goType: mmdbFieldSpecs[i].goType,
			})
		}
	}

	return fields
}

func classifyMMDBColumnMapping(
	norm string,
	dbType string,
	cfg *Config,
) (status string, goType string, include bool) {
	spec, _ := findMMDBField(norm)
	if spec == nil {
		return "", "", false
	}

	actual := unwrapMMDBScalarType(dbType)

	if actual == spec.dbType {
		return "unchanged", spec.goType, true
	}

	if actual == "STRING" {
		switch spec.goType {
		case "[]string":
			return "converted", spec.goType, true
		case "uint32", "float64", "bool":
			if cfg.ConvertEnumsAndNumbersToStrings {
				return "converted", spec.goType, true
			}
		}
	}

	if spec.goType == "bool" && actual == "UINT8" {
		return "converted", spec.goType, true
	}

	return "clickhouse_type_mismatch", spec.goType, true
}
