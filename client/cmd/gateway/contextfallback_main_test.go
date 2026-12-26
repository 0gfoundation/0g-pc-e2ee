package main

import (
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
