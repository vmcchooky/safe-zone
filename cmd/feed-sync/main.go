package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"safe-zone/internal/buildinfo"
	"safe-zone/internal/cache"
	"safe-zone/internal/correlation"
	"safe-zone/internal/feed"
	"safe-zone/internal/feedsync"
	"safe-zone/internal/logjson"
)

func main() {
	buildinfo.Link()

	flags := flag.NewFlagSet("feed-sync", flag.ExitOnError)
	settings, err := feedsync.ParseSettings(feedsync.ModeOneShot, flags, os.Args[1:])
	if err != nil {
		logjson.Error("invalid feed sync configuration", map[string]any{
			"service": "feed-sync",
			"error":   err.Error(),
		})
		os.Exit(1)
	}
	// On the shared default key, one --replace invocation stages only its own
	// source and then renames over the live set, deleting everything the other
	// sources wrote. Nothing in internal/feed can know the key is shared, so
	// the warning belongs at this layer.
	if settings.Replace {
		logjson.Warn("feed-sync replace mode requires exclusive ownership of the feed key", map[string]any{
			"service": "feed-sync",
			"source":  settings.Source,
			"key":     settings.Key,
		})
	}

	ctx := correlation.WithRunID(context.Background(), correlation.NewID("feed-sync"))
	if settings.Rollback {
		if code := runRollback(ctx, settings); code != 0 {
			os.Exit(code)
		}
		return
	}
	reports, err := feedsync.RunCycleAll(ctx, settings, "feed-sync")
	if err != nil {
		// A failing source does not stop the others, but the run as a whole
		// did not succeed, so the exit code says so.
		logjson.Error("feed sync completed with failures", correlation.Fields(ctx, map[string]any{
			"service": "feed-sync",
			"source":  settings.Source,
			"error":   err.Error(),
		}))
		if len(reports) == 0 {
			os.Exit(1)
		}
	}

	for _, report := range reports {
		encoded, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			logjson.Error("feed sync report encode failed", correlation.Fields(ctx, map[string]any{
				"service": "feed-sync",
				"error":   err.Error(),
			}))
			os.Exit(1)
		}

		logjson.Info("feed sync completed", correlation.Fields(ctx, map[string]any{
			"service": "feed-sync",
			"source":  settings.Source,
			"written": report.Written,
			"valid":   report.Stats.Valid,
			"invalid": report.Stats.Invalid,
		}))
		fmt.Println(string(encoded))
	}

	if !settings.DryRun && strings.TrimSpace(settings.RedisAddr) != "" {
		feedsync.WarnIfFeedOversized(ctx, settings.RedisAddr, settings.RedisPassword, settings.RedisDB, settings.Key)
	}

	if err != nil {
		os.Exit(1)
	}
}

func runRollback(ctx context.Context, settings feedsync.Settings) int {
	if strings.TrimSpace(settings.RedisAddr) == "" {
		logjson.Error("feed rollback requires redis address", map[string]any{"service": "feed-sync"})
		return 1
	}
	redisCache := cache.NewRedis(settings.RedisAddr, settings.RedisPassword, settings.RedisDB)
	defer func() { _ = redisCache.Close() }()
	if err := feed.Rollback(ctx, redisCache, settings.Key); err != nil {
		logjson.Error("feed rollback failed", correlation.Fields(ctx, map[string]any{
			"service": "feed-sync",
			"key":     settings.Key,
			"error":   err.Error(),
		}))
		return 1
	}
	activeKey, generation, err := feed.ResolveActiveKey(ctx, redisCache, settings.Key)
	if err != nil {
		logjson.Error("feed rollback resolve failed", correlation.Fields(ctx, map[string]any{
			"service": "feed-sync",
			"error":   err.Error(),
		}))
		return 1
	}
	logjson.Info("feed rollback completed", correlation.Fields(ctx, map[string]any{
		"service":    "feed-sync",
		"key":        settings.Key,
		"generation": generation,
		"active_key": activeKey,
	}))
	return 0
}
