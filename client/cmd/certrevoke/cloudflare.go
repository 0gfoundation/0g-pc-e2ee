package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// cloudflareAPI is Cloudflare's v4 API.
const cloudflareAPI = "https://api.cloudflare.com/client/v4"

// dnsRecord is one record of the delegation zone.
type dnsRecord struct {
	ID      string `json:"id,omitempty"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

// cloudflare reads and writes one zone's records, as switch.sh does.
type cloudflare struct {
	api, token, zone string
	client           *http.Client
	zoneID           string
}

func (c *cloudflare) do(ctx context.Context, method, path string, in, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.api+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare %s: %w", method, err)
	}
	defer res.Body.Close()
	var env struct {
		Success bool            `json:"success"`
		Errors  json.RawMessage `json:"errors"`
		Result  json.RawMessage `json:"result"`
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return fmt.Errorf("cloudflare %s %s: %w", method, path, err)
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return fmt.Errorf("cloudflare %s %s: %s, not a JSON answer", method, path, res.Status)
	}
	if !env.Success {
		return fmt.Errorf("cloudflare %s %s: %s: %s", method, path, res.Status, env.Errors)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.Result, out)
}

func (c *cloudflare) resolveZone(ctx context.Context) error {
	if c.zoneID != "" {
		return nil
	}
	var zones []struct {
		ID string `json:"id"`
	}
	if err := c.do(ctx, http.MethodGet, "/zones?status=active&name="+url.QueryEscape(c.zone), nil, &zones); err != nil {
		return err
	}
	if len(zones) == 0 {
		return fmt.Errorf("no active Cloudflare zone named %q visible to this token", c.zone)
	}
	c.zoneID = zones[0].ID
	return nil
}

func (c *cloudflare) records(ctx context.Context, name string) ([]dnsRecord, error) {
	if err := c.resolveZone(ctx); err != nil {
		return nil, err
	}
	var recs []dnsRecord
	err := c.do(ctx, http.MethodGet, "/zones/"+c.zoneID+"/dns_records?per_page=100&name="+url.QueryEscape(name), nil, &recs)
	return recs, err
}

// cname is the CNAME at name, or nil.
func (c *cloudflare) cname(ctx context.Context, name string) (*dnsRecord, error) {
	recs, err := c.records(ctx, name)
	if err != nil {
		return nil, err
	}
	for i := range recs {
		if recs[i].Type == "CNAME" {
			recs[i].Content = strings.TrimSuffix(recs[i].Content, ".")
			return &recs[i], nil
		}
	}
	return nil, nil
}

func (c *cloudflare) create(ctx context.Context, r dnsRecord) (id string, err error) {
	if err := c.resolveZone(ctx); err != nil {
		return "", err
	}
	var got dnsRecord
	err = c.do(ctx, http.MethodPost, "/zones/"+c.zoneID+"/dns_records", r, &got)
	return got.ID, err
}

func (c *cloudflare) update(ctx context.Context, id string, r dnsRecord) error {
	r.ID = ""
	return c.do(ctx, http.MethodPut, "/zones/"+c.zoneID+"/dns_records/"+id, r, nil)
}

func (c *cloudflare) delete(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/zones/"+c.zoneID+"/dns_records/"+id, nil, nil)
}
