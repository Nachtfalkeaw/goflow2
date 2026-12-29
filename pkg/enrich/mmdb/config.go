package mmdb

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type Profile string

const (
	ProfileCity Profile = "city"
	ProfileASN  Profile = "asn"
)

type DatabaseConfig struct {
	Path           string  `yaml:"path"`
	Profile        Profile `yaml:"profile"`
	SkipPrivateIPs bool    `yaml:"skipPrivateIPs"`
}

type Config struct {
	Databases []DatabaseConfig `yaml:"databases"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read mmdb config %q: %w", path, err)
	}

	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse mmdb config %q: %w", path, err)
	}

	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("parse trailing mmdb config %q: %w", path, err)
		}
		return nil, fmt.Errorf(
			"mmdb config %q must contain exactly one YAML document",
			path,
		)
	}

	executable, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve executable path: %w", err)
	}
	baseDir := filepath.Dir(executable)

	for i := range cfg.Databases {
		db := &cfg.Databases[i]
		db.Path = strings.TrimSpace(db.Path)
		if db.Path != "" && !filepath.IsAbs(db.Path) {
			db.Path = filepath.Join(baseDir, db.Path)
		}
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate mmdb config %q: %w", path, err)
	}

	return &cfg, nil
}

func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("config is nil")
	}
	if len(c.Databases) == 0 {
		return fmt.Errorf("databases must contain at least one database")
	}

	seen := make(map[string]struct{}, len(c.Databases))

	for i := range c.Databases {
		db := &c.Databases[i]

		db.Path = strings.TrimSpace(db.Path)
		if db.Path == "" {
			return fmt.Errorf("databases[%d].path is required", i)
		}
		db.Path = filepath.Clean(db.Path)

		db.Profile = Profile(strings.ToLower(strings.TrimSpace(string(db.Profile))))
		switch db.Profile {
		case ProfileCity, ProfileASN:
		default:
			return fmt.Errorf(
				"databases[%d].profile must be city or asn, got %q",
				i,
				db.Profile,
			)
		}

		if _, exists := seen[db.Path]; exists {
			return fmt.Errorf("database path %q is configured more than once", db.Path)
		}
		seen[db.Path] = struct{}{}
	}

	return nil
}
