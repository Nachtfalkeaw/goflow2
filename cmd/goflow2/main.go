package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/netsampler/goflow2/v3/pkg/goflow2/app"
	"github.com/netsampler/goflow2/v3/pkg/goflow2/config"

	_ "github.com/netsampler/goflow2/v3/format/binary"
	_ "github.com/netsampler/goflow2/v3/format/json"
	_ "github.com/netsampler/goflow2/v3/format/text"
	_ "github.com/netsampler/goflow2/v3/transport/file"
	_ "github.com/netsampler/goflow2/v3/transport/kafka"
)

var (
	version    = "custom-conntrack-ch"
	buildinfos = ""
	AppVersion = "GoFlow2 " + version + " " + buildinfos

	Version = flag.Bool("v", false, "Print version")
)

func main() {
	flag.StringVar(
		&app.GlobalEnrichOptions.ConnTrackConfigPath,
		"conntrack.config",
		"",
		"Path to FastConnTrack YAML config",
	)
	flag.StringVar(
		&app.GlobalEnrichOptions.MMDBConfigPath,
		"mmdb.config",
		"",
		"Path to MMDB enrichment YAML config",
	)
	flag.StringVar(
		&app.GlobalEnrichOptions.ClickHouseConfigPath,
		"clickhouse.config",
		"",
		"Path to ClickHouse writer YAML config",
	)
	flag.BoolVar(
		&app.GlobalEnrichOptions.PassDownToTransport,
		"enrich.passdown",
		false,
		"Also forward flows to standard goflow2 transport",
	)

	cfg := config.BindFlags(flag.CommandLine)
	flag.Parse()

	if *Version {
		fmt.Println(AppVersion)
		os.Exit(0)
	}

	application, err := app.New(cfg)
	if err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	if err := application.Run(ctx); err != nil {
		slog.Error("application error", slog.String("error", err.Error()))
		os.Exit(1)
	}
}
