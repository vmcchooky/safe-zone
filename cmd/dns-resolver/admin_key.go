package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"safe-zone/internal/config"
	"safe-zone/internal/logjson"
)

const localAdminSecretsFile = "tmp/local_admin_secrets.txt" // #nosec G101 -- file path only, not an embedded credential.
const localAdminAPIKeyName = "SAFE_ZONE_ADMIN_API_KEY"      // #nosec G101 -- environment variable name, not a credential value.

// loadResolverAdminAPIKey returns the bearer key that gates /metrics and GET /.
// Local/test Compose stacks generate that key in core-api and persist it under
// /app/tmp. dns-resolver must reuse the same file, otherwise the generated
// key authenticates core-api while the resolver keeps rejecting it.
func loadResolverAdminAPIKey(wait time.Duration) (string, error) {
	adminAPIKey, err := config.SecretStringE(localAdminAPIKeyName)
	if err != nil {
		return "", err
	}
	if adminAPIKey != "" || strings.TrimSpace(os.Getenv(localAdminAPIKeyName+"_FILE")) != "" {
		return adminAPIKey, nil
	}

	env, envErr := config.NormalizeEnvironment(os.Getenv("SAFE_ZONE_ENV"))
	if envErr != nil || !config.EnvironmentAllowsGeneratedSecrets(env) {
		return "", nil
	}

	deadline := time.Now().Add(wait)
	for {
		stored, readErr := readLocalAdminAPIKey()
		if readErr != nil {
			return "", readErr
		}
		if stored != "" {
			logjson.Info("reused generated local-only admin api key", map[string]any{
				"service":      "dns-resolver",
				"config_key":   localAdminAPIKeyName,
				"secrets_file": localAdminSecretsFile,
			})
			return stored, nil
		}
		if wait <= 0 || time.Now().After(deadline) {
			return "", nil
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func readLocalAdminAPIKey() (string, error) {
	data, err := os.ReadFile(localAdminSecretsFile)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read local admin secrets file: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && key == localAdminAPIKeyName && value != "" {
			return value, nil
		}
	}
	return "", nil
}
