package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"somas3c-sentinel/internal/store"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "BLOCKED:", err)
		os.Exit(1)
	}
}

const usageText = `Usage:
  sentinel-guard engagement activate --id ENGAGEMENT_ID --actor OPERATOR
  sentinel-guard engagement pause --id ENGAGEMENT_ID --actor OPERATOR
  sentinel-guard engagement close --id ENGAGEMENT_ID --actor OPERATOR
  sentinel-guard check --engagement ENGAGEMENT_ID --url https://hostname/path
  sentinel-guard fetch --engagement ENGAGEMENT_ID --url https://hostname/path [--method GET|HEAD]

Database path defaults to data/sentinel.db; override with SENTINEL_DB=/path/to/file.db`

func usage() error {
	return errors.New(usageText)
}

func openStore() (*store.Store, error) {
	path := os.Getenv("SENTINEL_DB")
	if path == "" {
		path = "data/sentinel.db"
	}
	return store.Open(path)
}

func required(id, actor string) error {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(actor) == "" {
		return errors.New("--id and --actor are required")
	}
	return nil
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}

	if args[0] == "--help" || args[0] == "-h" {
		fmt.Print(usageText)
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	if args[0] == "engagement" {
		if len(args) < 2 {
			return usage()
		}
		fs := flag.NewFlagSet("engagement "+args[1], flag.ContinueOnError)
		id := fs.String("id", "", "Engagement ID")
		actor := fs.String("actor", "", "Operator audit label")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("unexpected positional arguments")
		}
		if err := required(*id, *actor); err != nil {
			return err
		}

		s, err := openStore()
		if err != nil {
			return err
		}
		defer s.Close()

		switch args[1] {
		case "activate":
			err = s.ActivateEngagement(ctx, *actor, *id)
		case "pause":
			err = s.PauseEngagement(ctx, *actor, *id)
		case "close":
			err = s.CloseEngagement(ctx, *actor, *id)
		default:
			return usage()
		}
		if err != nil {
			return err
		}
		fmt.Println("Engagement status updated:", args[1], *id)
		return nil
	}

	if args[0] == "fetch" {
		return errors.New("standalone fetch is disabled; network requests require an authenticated worker lease and request budget")
	}

	if args[0] == "check" {
		fs := flag.NewFlagSet("check", flag.ContinueOnError)
		engagement := fs.String("engagement", "", "Engagement ID")
		targetURL := fs.String("url", "", "HTTPS target URL")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("unexpected positional arguments")
		}
		if strings.TrimSpace(*engagement) == "" || strings.TrimSpace(*targetURL) == "" {
			return errors.New("--engagement and --url are required")
		}

		s, err := openStore()
		if err != nil {
			return err
		}
		defer s.Close()

		plan, err := s.AuthorizeURL(
			ctx, *engagement, *targetURL, net.DefaultResolver,
		)
		if err != nil {
			return err
		}

		fmt.Println("TARGET PREFLIGHT PASSED")
		fmt.Println("Engagement:", plan.EngagementID)
		fmt.Println("Hostname:", plan.Hostname)
		fmt.Println("TCP port:", plan.Port)
		fmt.Println("TLS name:", plan.TLSName)
		fmt.Println("Pinned IP addresses:", strings.Join(plan.Addresses, ", "))
		fmt.Println("Plan valid until:", plan.ValidUntil)
		fmt.Println("Network connection: NOT ATTEMPTED")
		return nil
	}

	return usage()
}

func mainUsageOnly() {
	_ = usage()
}
