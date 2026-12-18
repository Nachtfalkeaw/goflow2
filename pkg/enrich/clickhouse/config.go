package clickhouse

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Address               string `yaml:"address"`
	User                  string `yaml:"user"`
	Password              string `yaml:"password"`
	Database              string `yaml:"database"`
	Table                 string `yaml:"table"`
	WriteTimeout          string `yaml:"writeTimeout"`
	DialTimeout           string `yaml:"dialTimeout"`
	TLS                   bool   `yaml:"tls"`
	TLSInsecureSkipVerify bool   `yaml:"tlsInsecureSkipVerify"`
	ConnectionMode        string `yaml:"connectionMode"`
	BatchMaxLines         int    `yaml:"batchMaxLines"`
	BatchMaxSizeMb        int    `yaml:"batchMaxSizeMb"`
	BatchTimeout          string `yaml:"batchTimeout"`
	Compression           bool   `yaml:"compression"`
	MaxOpenConns          int    `yaml:"maxOpenConns"`
	ConnMaxLifetime       string `yaml:"connMaxLifetime"`
	AsyncInsert           bool   `yaml:"asyncInsert"`
	WaitForAsyncInsert    bool   `yaml:"waitForAsyncInsert"`
	Protocol              string `yaml:"protocol"`

	LogFieldDataTypeInformation     bool `yaml:"logFieldDataTypeInformation"`
	ConvertEnumsAndNumbersToStrings bool `yaml:"convertEnumsAndNumbersToStrings"`
	ConvertStringsToFloats          bool `yaml:"convertStringsToFloats"`
	ConvertStringsToIPs             bool `yaml:"convertStringsToIPs"`
	ConvertFloatsToIntegers         bool `yaml:"convertFloatsToIntegers"`

	MaxRetries int    `yaml:"maxRetries"`
	MinBackoff string `yaml:"minBackoff"`
	MaxBackoff string `yaml:"maxBackoff"`
}

func DefaultConfig() Config {
	return Config{
		User:               "default",
		Database:           "default",
		Table:              "flows",
		WriteTimeout:       "60s",
		DialTimeout:        "10s",
		ConnectionMode:     "strict",
		BatchMaxLines:      200000,
		BatchMaxSizeMb:     100,
		BatchTimeout:       "15s",
		MaxOpenConns:       10,
		ConnMaxLifetime:    "30m",
		AsyncInsert:        true,
		WaitForAsyncInsert: false,
		Protocol:           "native",
		MaxRetries:         10,
		MinBackoff:         "100ms",
		MaxBackoff:         "5s",
	}
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read clickhouse config %q: %w", path, err)
	}
	cfg := DefaultConfig()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse clickhouse config %q: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) Validate() error {
	c.Address = strings.TrimSpace(c.Address)
	if c.Address == "" {
		return fmt.Errorf("address is required")
	}
	host, portText, err := net.SplitHostPort(c.Address)
	if err != nil || strings.TrimSpace(host) == "" {
		return fmt.Errorf("address must be valid host:port: %w", err)
	}
	if p, err := strconv.ParseUint(portText, 10, 16); err != nil || p == 0 {
		return fmt.Errorf("invalid address port %q", portText)
	}
	c.Protocol = strings.ToLower(strings.TrimSpace(c.Protocol))
	if c.Protocol != "native" && c.Protocol != "http" {
		return fmt.Errorf("protocol must be native or http, got %q", c.Protocol)
	}
	c.ConnectionMode = strings.ToLower(strings.TrimSpace(c.ConnectionMode))
	if c.ConnectionMode != "strict" && c.ConnectionMode != "lazy" {
		return fmt.Errorf("connectionMode must be strict or lazy, got %q", c.ConnectionMode)
	}
	if c.MaxOpenConns <= 0 || c.BatchMaxLines <= 0 || c.BatchMaxSizeMb <= 0 || c.MaxRetries < 0 {
		return fmt.Errorf("invalid pool/batch/retry limits")
	}
	if c.WaitForAsyncInsert && !c.AsyncInsert {
		return fmt.Errorf("waitForAsyncInsert requires asyncInsert=true")
	}
	for _, d := range []string{c.WriteTimeout, c.DialTimeout, c.BatchTimeout, c.ConnMaxLifetime, c.MinBackoff, c.MaxBackoff} {
		if _, err := time.ParseDuration(d); err != nil {
			return fmt.Errorf("invalid duration %q: %w", d, err)
		}
	}
	return nil
}
