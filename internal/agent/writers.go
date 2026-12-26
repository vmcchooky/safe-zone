package agent

import (
	"context"

	"github.com/redis/go-redis/v9"

	"safe-zone/internal/store"
)

type ProposalWriter interface {
	CreateAgentProposal(ctx context.Context, p store.AgentProposal) (store.AgentProposal, error)
}

type OverrideWriter interface {
	UpsertOverride(ctx context.Context, domain, action, reason string) error
}

type FeedWriter interface {
	Type(ctx context.Context, key string) (string, error)
	ZAdd(ctx context.Context, key string, members ...redis.Z) (int64, error)
	Increment(ctx context.Context, key string) (int64, error)
}

type WhitelistWriter interface {
	UpdateWhitelist(ctx context.Context, domains []string) error
	StreamWhitelist(ctx context.Context, fn func(string) error) error
	SaveWhitelistSnapshot(ctx context.Context, source string, domains []string) (int64, error)
	RestoreWhitelistSnapshot(ctx context.Context, id int64) (int, error)
}
