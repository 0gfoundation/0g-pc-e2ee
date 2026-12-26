package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The context fallback is off unless its flag or variable says otherwise.
func TestContextFallbackSwitch(t *testing.T) {
	for _, tc := range []struct {
		name      string
		env, args []string
		on        bool
	}{
		{"default", nil, nil, false},
		{"env", []string{"ZG_GATEWAY_CONTEXT_FALLBACK=true"}, nil, true},
		{"flag", nil, []string{"-context-fallback"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, logs := startGatewayMainLog(t, "http://127.0.0.1:1", tc.env, tc.args)
			if on := strings.Contains(logs(), "context fallback enabled"); on != tc.on {
				t.Errorf("on = %v, want %v\n%s", on, tc.on, logs())
			}
		})
	}
}

// Both compose files pass the variable on, off when unset, and both Phala
// deployments list it whatever its value: the keys are measured into the
// app-compose.
func TestContextFallbackIsDeployed(t *testing.T) {
	const entry = `(?m)^ +- "ZG_GATEWAY_CONTEXT_FALLBACK=\$\{ZG_GATEWAY_CONTEXT_FALLBACK:-false\}"$`
	const key = `(?m)^CVM_ENV_ZG_GATEWAY_CONTEXT_FALLBACK=(true|false)$`
	for path, want := range map[string]string{
		composePath: entry,
		"../../../deploy/tapp/docker-compose.yml": entry,
		"../../../deploy/phala/env/staging.env":   key,
		"../../../deploy/phala/env/mainnet.env":   key,
	} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(want).Match(b) {
			t.Errorf("%s: no line matches %s", path, want)
		}
	}
}
