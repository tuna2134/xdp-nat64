package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/takehaya/goxdp-template/pkg/nat64"
	"github.com/takehaya/goxdp-template/pkg/version"
	"github.com/urfave/cli"
)

func main() {
	if err := newApp(version.Version).Run(os.Args); err != nil {
		log.Fatal(err)
	}
}

func newApp(ver string) *cli.App {
	app := cli.NewApp()
	app.Name = "xdp-nat64"
	app.Version = ver
	app.Usage = "Stateful NAT64 with XDP"
	app.EnableBashCompletion = true
	app.Flags = []cli.Flag{
		cli.StringFlag{
			Name:  "config",
			Usage: "NAT64 JSON configuration file (required)",
		},
		cli.StringSliceFlag{
			Name:  "device",
			Usage: "Ingress interface to attach to (repeatable; defaults to v4_interface and v6_interface from config)",
		},
		cli.BoolFlag{
			Name:  "generic",
			Usage: "Allow generic XDP fallback when driver mode is unavailable",
		},
		cli.IntFlag{
			Name:  "stats-interval",
			Value: 10,
			Usage: "Periodic statistics logging interval in seconds (0 disables logging)",
		},
		cli.BoolFlag{
			Name:  "no-slowpath",
			Usage: "Disable the userspace slow-path translator/injector",
		},
	}
	app.Action = run
	return app
}

func run(ctx *cli.Context) error {
	configPath := ctx.String("config")
	if configPath == "" {
		return errors.New("--config is required")
	}
	cfg, err := nat64.LoadConfig(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid config: %w", err)
	}

	devices := append([]string(nil), ctx.StringSlice("device")...)
	if len(devices) == 0 {
		if cfg.V4Interface != "" {
			devices = append(devices, cfg.V4Interface)
		}
		if cfg.V6Interface != "" && cfg.V6Interface != cfg.V4Interface {
			devices = append(devices, cfg.V6Interface)
		}
	}
	if len(devices) == 0 {
		return errors.New("no ingress devices: specify --device or v4_interface/v6_interface")
	}
	seen := make(map[string]bool, len(devices))
	for _, dev := range devices {
		if seen[dev] {
			return fmt.Errorf("duplicate interface %q", dev)
		}
		seen[dev] = true
	}

	statsInterval := ctx.Int("stats-interval")
	if statsInterval < 0 {
		return errors.New("--stats-interval must not be negative")
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("remove memlock limit: %w", err)
	}
	objs, err := nat64.Load(cfg)
	if err != nil {
		return err
	}
	defer func() {
		if err := objs.Close(); err != nil {
			log.Printf("close BPF objects: %v", err)
		}
	}()

	detach, err := objs.Attach(devices, ctx.Bool("generic"))
	if err != nil {
		return err
	}
	defer func() {
		if err := detach(); err != nil {
			log.Printf("detach XDP: %v", err)
		}
	}()

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	var wg sync.WaitGroup
	defer func() {
		stop()
		wg.Wait()
	}()

	gc := nat64.NewGC(objs, time.Duration(cfg.GCIntervalSec)*time.Second)
	wg.Add(1)
	go func() {
		defer wg.Done()
		gc.Start(sigCtx)
	}()

	if !ctx.Bool("no-slowpath") {
		sp, err := nat64.NewSlowPath(objs, cfg)
		if err != nil {
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sp.Run(sigCtx); err != nil && sigCtx.Err() == nil {
				log.Printf("slow path: %v", err)
			}
		}()
	}

	log.Printf("xdp-nat64 attached to %v", devices)
	var statsTicker *time.Ticker
	var statsC <-chan time.Time
	if statsInterval > 0 {
		statsTicker = time.NewTicker(time.Duration(statsInterval) * time.Second)
		defer statsTicker.Stop()
		statsC = statsTicker.C
	}

	for {
		select {
		case <-sigCtx.Done():
			log.Printf("xdp-nat64 shutting down")
			return nil
		case <-statsC:
			stats, err := nat64.ReadStats(objs.Nat64StatsMap)
			if err != nil {
				log.Printf("read stats: %v", err)
				continue
			}
			log.Printf("nat64 stats: %s", nat64.FormatStats(stats))
		}
	}
}
