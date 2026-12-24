package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// letsEncrypt is the CA the gateways' certificates come from.
const letsEncrypt = acme.LetsEncryptURL

// parseAccountKey reads a PEM private key, PKCS #8, SEC 1 or PKCS #1: what
// `openssl genpkey`, `openssl ecparam -genkey` and `openssl genrsa` write.
func parseAccountKey(s string) (crypto.Signer, error) {
	rest := []byte(s)
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return nil, errors.New("no private key in PEM form")
		}
		var k any
		var err error
		switch b.Type {
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(b.Bytes)
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
		default: // `openssl ecparam` writes EC PARAMETERS first
			continue
		}
		if err != nil {
			return nil, err
		}
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("a %T cannot sign", k)
		}
		return signer, nil
	}
}

// authorize proves to the CA that this account controls the domain, which is what lets
// it revoke certificates another account obtained. It orders a certificate and
// completes the order's challenge, and never finalizes the order: nothing is issued.
//
// The returned function deactivates the authorizations. Until then the account key
// could obtain a certificate for the domain, so the caller always runs it.
func (r *run) authorize(ctx context.Context, sw switches) (release func(), err error) {
	release = func() {}
	if _, err := r.acme.Register(ctx, &acme.Account{}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return release, fmt.Errorf("ACME account: %w", err)
	}
	order, err := r.acme.AuthorizeOrder(ctx, acme.DomainIDs(r.names.domain))
	if err != nil {
		return release, fmt.Errorf("ACME order for %s: %w", r.names.domain, err)
	}
	release = func() {
		// Its own deadline: this has to happen after a cancelled run too.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		for _, u := range order.AuthzURLs {
			if err := r.acme.RevokeAuthorization(ctx, u); err != nil {
				r.logf("warning: could not deactivate the authorization %s, which lapses by itself: %v", u, err)
				continue
			}
			r.logf("authorization deactivated")
		}
	}
	for _, u := range order.AuthzURLs {
		z, err := r.acme.GetAuthorization(ctx, u)
		if err != nil {
			return release, fmt.Errorf("ACME authorization: %w", err)
		}
		switch z.Status {
		case acme.StatusValid: // left by a run that ended before deactivating it
			r.logf("the account already holds a valid authorization for %s", z.Identifier.Value)
			continue
		case acme.StatusPending:
		default:
			return release, fmt.Errorf("ACME authorization for %s is %s", z.Identifier.Value, z.Status)
		}
		var ch *acme.Challenge
		for _, c := range z.Challenges {
			if c.Type == "dns-01" {
				ch = c
			}
		}
		if ch == nil {
			return release, fmt.Errorf("the CA offers no dns-01 challenge for %s", z.Identifier.Value)
		}
		value, err := r.acme.DNS01ChallengeRecord(ch.Token)
		if err != nil {
			return release, err
		}
		if err := r.withChallenge(ctx, sw, value, func() error {
			if _, err := r.acme.Accept(ctx, ch); err != nil {
				return fmt.Errorf("dns-01 challenge: %w", err)
			}
			if _, err := r.acme.WaitAuthorization(ctx, u); err != nil {
				return fmt.Errorf("dns-01 validation: %w", err)
			}
			return nil
		}); err != nil {
			return release, err
		}
		r.logf("the CA validated control of %s", z.Identifier.Value)
	}
	return release, nil
}

// withChallenge runs f while the domain's _acme-challenge answers value: the issuance
// switch is lent to the ops record for that long, and put back whatever happens. No
// side can renew meanwhile, which costs a renewal due in those minutes one retry.
func (r *run) withChallenge(ctx context.Context, sw switches, value string, f func() error) (err error) {
	ops := r.names.ops()
	// The record is this command's alone, so anything there is left from a run that died.
	if err := r.clearOps(ctx); err != nil {
		return err
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if cerr := r.clearOps(cctx); cerr != nil {
			r.logf("warning: the challenge record %s is still there; the next run removes it: %v", ops, cerr)
		}
	}()
	if _, err := r.cf.create(ctx, dnsRecord{Type: "TXT", Name: ops, Content: `"` + value + `"`, TTL: 60}); err != nil {
		return err
	}

	// Read again now: checking the certificates took a while, and someone may have moved
	// a switch by hand since. What they set must not be overwritten.
	now, err := readSwitches(ctx, r.cf, r.names)
	if err != nil {
		return err
	}
	if now.live != sw.live || now.acme.ID != sw.acme.ID || !strings.EqualFold(now.acme.Content, sw.acme.Content) {
		return fmt.Errorf("the switches were moved during this run (live side %s, issuance on %s): run it again", now.live, now.acme.Content)
	}

	// Set before the write: one that failed on the way back may still have been applied.
	defer func() {
		if rerr := r.giveBack(ctx, sw.acme.Content, sw.acme.TTL); rerr != nil {
			err = errors.Join(err, rerr)
		}
	}()
	lent := *sw.acme
	lent.Content = ops
	if err := r.cf.update(ctx, sw.acme.ID, lent); err != nil {
		return err
	}
	r.logf("issuance switch lent to %s", ops)

	if err := r.visible(ctx, r.cf.zone, r.names.acmeSwitch(), value); err != nil {
		return err
	}
	// The CA's resolvers may hold the switch's old target for its TTL.
	ttl := time.Duration(sw.acme.TTL) * time.Second
	if sw.acme.TTL <= 1 { // Cloudflare's "automatic"
		ttl = 5 * time.Minute
	}
	r.logf("every nameserver answers with the challenge; waiting %s for caches", ttl)
	if err := r.sleep(ctx, ttl); err != nil {
		return err
	}
	return f()
}

// backoff is how long to wait before asking the CA again, after its nth answer that is
// worth a retry (a 5xx, a 429, a stale nonce). 0 gives up, and the caller then gets what
// the CA answered. acme.Client's own never does: it would repeat one request until the
// run's time was up.
func backoff(n int, _ *http.Request, res *http.Response) time.Duration {
	const tries, longest = 5, 30 * time.Second
	if n >= tries {
		return 0
	}
	d := time.Second << (n - 1)
	if v := res.Header.Get("Retry-After"); v != "" {
		var after time.Duration
		if secs, err := strconv.Atoi(v); err == nil {
			after = time.Duration(secs) * time.Second
		} else if at, err := http.ParseTime(v); err == nil {
			after = time.Until(at)
		}
		if after > longest { // a rate limit: no use waiting for it here
			return 0
		}
		d = max(d, after)
	}
	return d
}

// caAnswers watches what the CA answers. acme.Client reports a certificate that was
// revoked already as success, and drops an error answer when the time runs out during
// the retry after it.
type caAnswers struct {
	http.RoundTripper
	already bool   // it said the certificate was revoked already
	failure string // its last other error
}

func (t *caAnswers) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := t.RoundTripper.RoundTrip(req)
	if err != nil || res.StatusCode < 400 {
		return res, err
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	res.Body.Close()
	if err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(b))
	var problem struct{ Type, Detail string }
	_ = json.Unmarshal(b, &problem) // not every error has one
	if problem.Type == "urn:ietf:params:acme:error:alreadyRevoked" {
		t.already = true
	} else {
		t.failure = strings.TrimSpace(fmt.Sprintf("%s %s %s", res.Status, problem.Type, problem.Detail))
	}
	return res, nil
}

// revokeAll revokes each certificate in turn. One the CA does not revoke, in its tries
// and its time, does not keep the others from being asked for. A run that is cancelled
// or out of time starts no further one.
func (r *run) revokeAll(ctx context.Context, todo []*target) error {
	hc := http.Client{}
	if r.acme.HTTPClient != nil {
		hc = *r.acme.HTTPClient
	}
	if hc.Transport == nil {
		hc.Transport = http.DefaultTransport
	}
	ca := &caAnswers{RoundTripper: hc.Transport}
	hc.Transport = ca
	r.acme.HTTPClient = &hc

	stopped := func() string {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "the run was out of time"
		}
		return "the run was cancelled"
	}
	failed, left := 0, 0
	for _, t := range todo {
		if ctx.Err() != nil {
			left++
			t.Detail = "not attempted: " + stopped()
			continue
		}
		ca.already, ca.failure = false, ""
		cctx, cancel := context.WithTimeout(ctx, r.perCert)
		err := r.acme.RevokeCert(cctx, nil, t.der, acme.CRLReasonCessationOfOperation)
		cancel()
		var answer *acme.Error
		switch {
		case err != nil:
			failed++
			t.Action, t.Detail = actFailed, err.Error()
			if !errors.As(err, &answer) { // no answer to the last request
				if ca.failure != "" {
					t.Detail += "; before that the CA answered " + ca.failure
				}
				t.Detail += "; it may be revoked all the same, and the CA's CRL will say"
			}
			if ctx.Err() != nil {
				t.Detail = stopped() + " while the CA was being asked: " + t.Detail
			}
			r.logf("FAILED  %s: %s", t.CertSHA256, t.Detail)
		case ca.already:
			t.Action, t.Detail = actSkip, "the CA answers that it is revoked already; its CRL has the time and the reason"
			if ca.failure != "" {
				t.Detail += " (it may have been this run: an earlier try got " + ca.failure + ")"
			}
			r.logf("skip    %s: %s", t.CertSHA256, t.Detail)
		default:
			at := r.now().UTC().Truncate(time.Second)
			t.Action, t.RequestedAt, t.Reason = actRevoked, &at, "cessationOfOperation"
			r.logf("revoked %s", t.CertSHA256)
		}
	}
	if failed+left > 0 {
		return fmt.Errorf("of %d certificate(s), %d failed and %d were not attempted", len(todo), failed, left)
	}
	return nil
}

func (r *run) clearOps(ctx context.Context) error {
	recs, err := r.cf.records(ctx, r.names.ops())
	if err != nil {
		return err
	}
	for _, rec := range recs {
		if err := r.cf.delete(ctx, rec.ID); err != nil {
			return err
		}
	}
	return nil
}

// giveBack points the issuance switch at target again if it is still lent. One that
// names something else was moved by someone else, and is theirs.
func (r *run) giveBack(ctx context.Context, target string, ttl int) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	var err error
	for try := range 5 {
		if try > 0 {
			if r.sleep(ctx, 5*time.Second) != nil {
				break
			}
		}
		var now *dnsRecord
		if now, err = r.cf.cname(ctx, r.names.acmeSwitch()); err != nil {
			continue
		}
		switch {
		case now == nil:
			err = errors.New("the switch has no CNAME")
			continue
		case strings.EqualFold(now.Content, target):
			r.logf("issuance switch is on %s", target)
			return nil
		case !strings.EqualFold(now.Content, r.names.ops()):
			r.logf("warning: the issuance switch was moved to %s during this run; left there", now.Content)
			return nil
		}
		back := *now
		back.Content, back.TTL = target, ttl
		err = r.cf.update(ctx, now.ID, back)
		if err == nil {
			r.logf("issuance switch given back to %s", target)
			return nil
		}
	}
	return fmt.Errorf("THE ISSUANCE SWITCH IS STILL LENT, so no side can renew: run `switch.sh acme live`: %w", err)
}
