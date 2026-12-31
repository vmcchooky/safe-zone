package feed

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"safe-zone/internal/cache"
)

func TestFeedSyncRollbackCLI(t *testing.T) {
	server, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)

	redisCache := cache.NewRedis(server.Addr(), "", 0)
	t.Cleanup(func() { _ = redisCache.Close() })
	ctx := context.Background()
	live := float64(time.Now().Add(time.Hour).Unix())

	if _, err := EnsureGeneration(ctx, redisCache, DefaultThreatFeedKey); err != nil {
		t.Fatal(err)
	}
	if _, err := redisCache.ZAdd(ctx, GenerationKey(DefaultThreatFeedKey, 1), redis.Z{Score: live, Member: "old.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := PublishGeneration(ctx, redisCache, DefaultThreatFeedKey, map[string]float64{"new.test": live}); err != nil {
		t.Fatal(err)
	}

	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	bin := filepath.Join(t.TempDir(), "feed-sync")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	build := exec.Command("go", "build", "-o", bin, "./cmd/feed-sync")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build feed-sync: %v\n%s", err, out)
	}

	cmd := exec.Command(bin, "--rollback", "--redis-addr", server.Addr(), "--key", DefaultThreatFeedKey)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "SAFE_ZONE_FEED_ADMISSION_MODE=legacy")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("feed-sync --rollback: %v\n%s", err, out)
	}

	_, gen, err := ResolveActiveKey(ctx, redisCache, DefaultThreatFeedKey)
	if err != nil {
		t.Fatal(err)
	}
	if gen != 1 {
		t.Fatalf("CLI rollback generation = %d, want 1", gen)
	}
	if _, err := redisCache.ZScore(ctx, GenerationKey(DefaultThreatFeedKey, 1), "old.test"); err != nil {
		t.Fatalf("CLI rollback lost previous membership: %v", err)
	}
}
