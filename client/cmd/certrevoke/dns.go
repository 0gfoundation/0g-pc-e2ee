package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// names are the delegation zone's records switch.sh and each side's dstack-ingress
// own (deploy/phala/switch.sh, "Where the switch lives"), and the one this command
// owns: ops.
type names struct {
	domain, zone string
	labels       []string // the sides' sub-zone labels
	txtPrefix    string
	// The cluster a side runs in when it publishes none, by label.
	fallbackBase map[string]string
	baseSuffixes []string
}

func (n names) acmeSwitch() string { return "_acme-challenge." + n.domain + "." + n.zone }
func (n names) addrSwitch() string { return n.txtPrefix + "." + n.domain + "." + n.zone }
func (n names) acmeSide(l string) string {
	return "_acme-challenge." + n.domain + "." + l + "." + n.zone
}
func (n names) addrSide(l string) string {
	return n.txtPrefix + "." + n.domain + "." + l + "." + n.zone
}
func (n names) aliasSide(l string) string { return n.domain + "." + l + "." + n.zone }

// ops is where the challenge of a revocation is answered. Never a side's own
// _acme-challenge record: its dstack-ingress replaces that record when it renews and
// deletes it afterwards, and we would be doing the same to it.
func (n names) ops() string { return n.acmeSide("ops") }

// envFile reads the settings this command shares with switch.sh from its
// env/<target>.env: KEY=VALUE lines, values optionally quoted. The process
// environment wins, as it does for switch.sh.
func envFile(path string) (func(key, def string) string, error) {
	vals := map[string]string{}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimPrefix(strings.TrimSpace(line), "export ")
			k, v, ok := strings.Cut(line, "=")
			if !ok || strings.HasPrefix(line, "#") {
				continue
			}
			v = strings.TrimSpace(v)
			if len(v) >= 2 && (v[0] == '\'' || v[0] == '"') && v[len(v)-1] == v[0] {
				v = v[1 : len(v)-1]
			}
			vals[k] = v
		}
	}
	return func(key, def string) string {
		v, ok := os.LookupEnv(key)
		if !ok {
			v = vals[key]
		}
		if v == "" {
			return def
		}
		return v
	}, nil
}

// side is one side of the deployment as the delegation zone has it.
type side struct {
	label string
	// hosts reach the side directly whatever the traffic switch says:
	// <app_id>-443s.<its cluster>, one per address it publishes.
	hosts []string
	// published: it publishes an app address, so it has or had a CVM.
	published bool
	// why it has no hosts, when it has none.
	missing string
}

// switches is the state of the switch layer.
type switches struct {
	live  string     // the label the traffic switch names
	acme  *dnsRecord // the issuance switch
	sides []side
}

var (
	appAddr  = regexp.MustCompile(`^([0-9A-Za-z]+):\d+$`)
	hostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)
)

func readSwitches(ctx context.Context, cf *cloudflare, n names) (switches, error) {
	var s switches
	addr, err := cf.cname(ctx, n.addrSwitch())
	if err != nil {
		return s, err
	}
	for _, l := range n.labels {
		if addr != nil && strings.EqualFold(addr.Content, n.addrSide(l)) {
			s.live = l
		}
	}
	if s.live == "" {
		return s, fmt.Errorf("the traffic switch %s names none of the sides, so which one is live is unknown", n.addrSwitch())
	}
	if s.acme, err = cf.cname(ctx, n.acmeSwitch()); err != nil {
		return s, err
	}
	if s.acme == nil {
		return s, fmt.Errorf("the issuance switch %s has no CNAME", n.acmeSwitch())
	}
	for _, l := range n.labels {
		sd, err := readSide(ctx, cf, n, l)
		if err != nil {
			return s, err
		}
		s.sides = append(s.sides, sd)
	}
	return s, nil
}

func readSide(ctx context.Context, cf *cloudflare, n names, label string) (side, error) {
	s := side{label: label}
	base := n.fallbackBase[label]
	alias, err := cf.cname(ctx, n.aliasSide(label))
	if err != nil {
		return s, err
	}
	if alias != nil {
		if b := n.publishedBase(alias.Content); b != "" {
			base = b
		}
	}
	recs, err := cf.records(ctx, n.addrSide(label))
	if err != nil {
		return s, err
	}
	for _, r := range recs {
		m := appAddr.FindStringSubmatch(strings.Trim(r.Content, `"`))
		if r.Type != "TXT" || m == nil {
			continue
		}
		s.published = true
		if base == "" {
			s.missing = "publishes no cluster"
			continue
		}
		s.hosts = append(s.hosts, m[1]+"-443s."+base)
	}
	if len(s.hosts) == 0 && s.missing == "" {
		s.missing = "publishes no app address"
	}
	return s, nil
}

// publishedBase is the cluster in a side's own serving CNAME, `_.<base>`, or "" for
// anything but a host under the platform's domain (switch.sh, published_base_of).
func (n names) publishedBase(target string) string {
	b, ok := strings.CutPrefix(target, "_.")
	if !ok || !hostname.MatchString(b) {
		return ""
	}
	for _, sfx := range n.baseSuffixes {
		if strings.HasSuffix(strings.ToLower(b), "."+strings.ToLower(sfx)) {
			return b
		}
	}
	return ""
}

// authoritative waits until every nameserver of zone answers a TXT query for name
// with value, following the CNAME at name inside the zone.
func authoritative(ctx context.Context, zone, name, value string) error {
	nss, err := net.DefaultResolver.LookupNS(ctx, zone)
	if err != nil {
		return fmt.Errorf("nameservers of %s: %w", zone, err)
	}
	var servers []string
	for _, ns := range nss {
		ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", ns.Host)
		if err != nil {
			return fmt.Errorf("nameserver %s: %w", ns.Host, err)
		}
		servers = append(servers, net.JoinHostPort(ips[0].String(), "53"))
	}
	if len(servers) == 0 {
		return fmt.Errorf("%s has no nameservers", zone)
	}
	return waitTXT(ctx, servers, name, value, 5*time.Second)
}

func waitTXT(ctx context.Context, servers []string, name, value string, every time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	for _, server := range servers {
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, server)
		}}
		for {
			got, err := r.LookupTXT(ctx, name+".")
			if slices.Contains(got, value) {
				break
			}
			if err == nil {
				err = errors.New("it answers without the challenge")
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("nameserver %s does not serve the challenge at %s: %w", server, name, err)
			case <-time.After(every):
			}
		}
	}
	return nil
}
