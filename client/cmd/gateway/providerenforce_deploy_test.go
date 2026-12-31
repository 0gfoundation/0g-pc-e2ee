package main

import (
	"os"
	"regexp"
	"testing"

	"github.com/0gfoundation/0g-pc-e2ee/client/certcheck"
	"github.com/0gfoundation/0g-pc-e2ee/client/registry"
)

// Provider enforce is on in staging alone. It refuses every TEE provider without a registry
// record, so a deployment whose registry is not deployed must not have it: the compose both
// share leaves it off, and only an env file turns it on. Mainnet lists it as "false", not by
// omission: the key's presence is in the app-compose and its value is not, so turning it on
// there then needs no new GATEWAY record.
func TestProviderEnforceWhereDeployed(t *testing.T) {
	compose, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^ +- "ZG_GATEWAY_PROVIDER_ENFORCE=\$\{ZG_GATEWAY_PROVIDER_ENFORCE:-false\}"$`).Match(compose) {
		t.Errorf("%s does not pass ZG_GATEWAY_PROVIDER_ENFORCE on, off by default", composePath)
	}
	for target, want := range map[string]string{"staging": "true", "mainnet": "false"} {
		b, err := os.ReadFile("../../../deploy/phala/env/" + target + ".env")
		if err != nil {
			t.Fatal(err)
		}
		value := func(key string) string {
			if m := regexp.MustCompile(`(?m)^` + key + `=(.*)$`).FindSubmatch(b); m != nil {
				return string(m[1])
			}
			return ""
		}
		got := value("CVM_ENV_ZG_GATEWAY_PROVIDER_ENFORCE")
		if got != want {
			t.Errorf("%s.env sets provider enforce to %q, want %q", target, got, want)
		}
		if got != "true" {
			continue
		}
		// The registry the gateway reads is the one its domain is pinned to.
		env, _ := certcheck.DomainEnvironment(value("DOMAIN"))
		if d, err := registry.Deployments(env); err != nil || len(d.Deployments) == 0 {
			t.Errorf("%s.env turns provider enforce on, but its registry (%q) has no deployment: %v", target, env, err)
		}
	}
}
