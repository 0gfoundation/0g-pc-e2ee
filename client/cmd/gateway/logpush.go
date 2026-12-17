package main

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/dstack"
	"github.com/0gfoundation/0g-pc-e2ee/client/logpush"
)

// logPushCloseTimeout bounds how long shutdown waits to send what is still
// queued. Docker gives a stopping container 10 s before SIGKILL, and the server's
// own drain comes first.
const logPushCloseTimeout = 5 * time.Second

// startLogPush starts copying the log to the receiver at rawURL, or returns nil
// when neither the URL nor the token is set. One without the other is a
// misconfiguration and an error: a deployment that meant to keep its records must
// not start up silently keeping none.
//
// The batch's source labels: app_id (which side of a blue/green pair), app_name,
// instance_id (which CVM), from the identity cvm-identity wrote; and release, the
// tag of the published release this compose matched, read from identity on each
// batch, since that lookup settles after startup (and stays empty for a
// deployment of an unreleased compose).
//
// logger is the stdout logger before the tee: the pusher's own diagnostics go
// there and only there, so a failing push cannot feed itself.
func startLogPush(rawURL, token string, info dstack.Info, identity *atomic.Pointer[identityCache], logger *slog.Logger) (*logpush.Pusher, error) {
	switch {
	case rawURL == "" && token == "":
		return nil, nil
	case rawURL == "":
		return nil, errors.New("ZG_LOG_PUSH_TOKEN is set but ZG_LOG_PUSH_URL is not")
	case token == "":
		return nil, errors.New("ZG_LOG_PUSH_URL is set but ZG_LOG_PUSH_TOKEN is not")
	}
	diag := logger
	if info.InstanceID != "" {
		diag = diag.With("instance_id", info.InstanceID)
	}
	p, err := logpush.New(logpush.Config{
		URL:   rawURL,
		Token: token,
		Source: func() map[string]string {
			src := map[string]string{"app_id": info.AppID, "app_name": info.AppName, "instance_id": info.InstanceID}
			if c := identity.Load(); c != nil {
				src["release"] = c.Release()
			}
			return src
		},
		Diag: diag,
	})
	if err != nil {
		return nil, err
	}
	host := ""
	if u, err := url.Parse(rawURL); err == nil {
		host = u.Host
	}
	diag.Info("log push enabled", "receiver_host", host)
	return p, nil
}

// stopLogPush sends what is still queued, within logPushCloseTimeout. A nil
// pusher is a no-op.
func stopLogPush(p *logpush.Pusher) {
	if p == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), logPushCloseTimeout)
	defer cancel()
	p.Close(ctx)
}
