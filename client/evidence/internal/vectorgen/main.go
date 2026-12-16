// Command vectorgen writes the gateway-evidence test vectors
// (protocol/GATEWAY-EVIDENCE.md §9) from real archived records.
//
//	go run ./evidence/internal/vectorgen -archive <records checkout> \
//	    -out ../protocol/testdata/gateway-evidence
//
// Positive vectors are records exactly as archived. Every negative vector is one of
// them with one stated mutation, so the steps before the targeted one still pass and
// the vector isolates one failure. The expected outcomes are written here by hand, per
// mutation, from the spec — not by running the verifier — so a verifier that drifts
// from the spec fails them. The informational fields of a passing record (compose
// hash, release, evaluation time) are the values the reference verifier reported for
// the unmodified records, reviewed when the vectors were made.
//
// File contents are content-addressed: each vector names a file as "sha256:<hex>",
// stored once under blobs/<hex>, so the same quote or manifest shared by many vectors
// is kept once.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0gfoundation/0g-pc-e2ee/client/evidence"
	"github.com/0gfoundation/0g-pc-e2ee/client/provenance"
	"github.com/0gfoundation/0g-pc-e2ee/client/release"
)

type vector struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Domain      string            `json:"domain"`
	CertSHA256  string            `json:"cert_sha256"`
	Records     []vrecord         `json:"records"`
	AppCompose  map[string]string `json:"app_compose"`
	Approval    approval          `json:"approval"`
	// SigstoreTrustedRoot pins the trust root the records' timestamps verify against.
	SigstoreTrustedRoot string `json:"sigstore_trusted_root"`
	Online              bool   `json:"online"`
	Expect              expect `json:"expect"`
}

type vrecord struct {
	Files map[string]string `json:"files"`
	Dir   struct {
		CertSHA256  string `json:"cert_sha256"`
		QuoteSHA256 string `json:"quote_sha256"`
	} `json:"dir"`
}

type approval struct {
	Releases []vrelease `json:"releases"`
	OSImages []vimage   `json:"os_images"`
}

type vrelease struct {
	Tag                     string `json:"tag"`
	DockerComposeReleaseYML string `json:"docker_compose_release_yml"`
}

type vimage struct {
	Name  string `json:"name"`
	MRTD  string `json:"mrtd"`
	RTMR1 string `json:"rtmr1"`
	RTMR2 string `json:"rtmr2"`
}

type expect struct {
	Status  string    `json:"status"`
	Records []erecord `json:"records"`
}

type erecord struct {
	Outcome         string            `json:"outcome"`
	Steps           map[string]string `json:"steps"`
	ComposeHash     string            `json:"compose_hash,omitempty"`
	MRConfigVersion int               `json:"mr_config_version,omitempty"`
	Release         string            `json:"release,omitempty"`
	OSImage         string            `json:"os_image,omitempty"`
	DCAPTime        string            `json:"dcap_time,omitempty"`
	Timestamp       string            `json:"timestamp,omitempty"`
}

// record is one archived record held in memory: its files by record-relative path.
type record struct {
	domain string
	files  map[string][]byte
	// certDir overrides the directory name the record is filed under (name mutations);
	// empty files it under the SHA-256 of its leaf.
	certDir string
}

func (r *record) clone() *record {
	c := &record{domain: r.domain, files: map[string][]byte{}, certDir: r.certDir}
	for k, v := range r.files {
		c.files[k] = append([]byte(nil), v...)
	}
	return c
}

func (r *record) certName() string { return "bundle/cert-" + r.domain + ".pem" }

func (r *record) leafSHA() string {
	block, _ := pem.Decode(r.files[r.certName()])
	if block == nil {
		log.Fatalf("record has no %s", r.certName())
	}
	s := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(s[:])
}

func (r *record) quoteSHA() string {
	s := sha256.Sum256(r.files["bundle/quote.json"])
	return hex.EncodeToString(s[:])
}

func (r *record) dirs() (string, string) {
	c := r.certDir
	if c == "" {
		c = r.leafSHA()
	}
	return c, r.quoteSHA()
}

// setManifestEntry rewrites sha256sum.txt with name → content (adding or replacing
// it), and stores the file. The quote still binds the original manifest, so this
// breaks V3 unless the mutation is meant to leave the manifest alone.
func (r *record) setBundleFile(name string, content []byte, inManifest bool) {
	r.files["bundle/"+name] = content
	if !inManifest {
		return
	}
	sum := sha256.Sum256(content)
	line := hex.EncodeToString(sum[:]) + "  " + name
	var out []string
	replaced := false
	for _, l := range strings.Split(strings.TrimRight(string(r.files["bundle/sha256sum.txt"]), "\n"), "\n") {
		if strings.HasSuffix(l, "  "+name) {
			l, replaced = line, true
		}
		out = append(out, l)
	}
	if !replaced {
		out = append(out, line)
	}
	r.files["bundle/sha256sum.txt"] = []byte(strings.Join(out, "\n") + "\n")
}

func (r *record) appendManifestLine(line string) {
	r.files["bundle/sha256sum.txt"] = append(r.files["bundle/sha256sum.txt"], []byte(line+"\n")...)
}

// editQuoteJSON rewrites one member of quote.json, keeping the others verbatim.
func (r *record) editQuoteJSON(member string, edit func(json.RawMessage) json.RawMessage) {
	var m map[string]json.RawMessage
	must(json.Unmarshal(r.files["bundle/quote.json"], &m))
	m[member] = edit(m[member])
	b, err := json.Marshal(m)
	must(err)
	r.files["bundle/quote.json"] = b
}

// flipQuoteByte flips one bit of the raw quote at offset off.
func (r *record) flipQuoteByte(off int) {
	r.editQuoteJSON("quote", func(v json.RawMessage) json.RawMessage {
		var s string
		must(json.Unmarshal(v, &s))
		raw, err := hex.DecodeString(s)
		must(err)
		raw[off] ^= 0x01
		b, _ := json.Marshal(hex.EncodeToString(raw))
		return b
	})
}

// editLastRTMR3Event changes the payload of the last imr-3 event, so the log no longer
// replays to the quote's RTMR3.
func (r *record) editLastRTMR3Event() {
	r.editQuoteJSON("event_log", func(v json.RawMessage) json.RawMessage {
		inner := []byte(v)
		var s string
		wasString := json.Unmarshal(v, &s) == nil
		if wasString {
			inner = []byte(s)
		}
		var entries []map[string]any
		must(json.Unmarshal(inner, &entries))
		for i := len(entries) - 1; i >= 0; i-- {
			if imr, _ := entries[i]["imr"].(float64); imr == 3 {
				entries[i]["event_payload"] = hex.EncodeToString([]byte("edited")) + entries[i]["event_payload"].(string)
				break
			}
		}
		b, err := json.Marshal(entries)
		must(err)
		if wasString {
			b, _ = json.Marshal(string(b))
		}
		return b
	})
}

func (r *record) dropCollateral() {
	for k := range r.files {
		if strings.HasPrefix(k, "collateral/") {
			delete(r.files, k)
		}
	}
}

func (r *record) dropTimestamps() {
	for k := range r.files {
		if strings.HasPrefix(k, "timestamps/") {
			delete(r.files, k)
		}
	}
}

// copyQEIdentity appends to each capture's QE Identity body, after Intel's signed
// "enclaveIdentity", an unsigned "EnclaveIdentity" whose MISCSELECT and attribute
// masks and values are cleared, so it would accept any QE's. The signed member and
// Intel's signature over it are unchanged; every other byte of the capture is kept.
func (r *record) copyQEIdentity() {
	n := 0
	for k, b := range r.files {
		if !strings.HasPrefix(k, "collateral/") {
			continue
		}
		var c map[string]json.RawMessage
		must(json.Unmarshal(b, &c))
		var resps []map[string]json.RawMessage
		must(json.Unmarshal(c["responses"], &resps))
		for _, resp := range resps {
			var u string
			must(json.Unmarshal(resp["url"], &u))
			if !strings.Contains(u, "/tdx/certification/v4/qe/identity") {
				continue
			}
			var body []byte
			must(json.Unmarshal(resp["body_base64"], &body))
			var members map[string]json.RawMessage
			must(json.Unmarshal(body, &members))
			var qe map[string]any
			must(json.Unmarshal(members["enclaveIdentity"], &qe))
			qe["miscselect"], qe["miscselectMask"] = "00000000", "00000000"
			zero := strings.Repeat("0", 32)
			qe["attributes"], qe["attributesMask"] = zero, zero
			cp, err := json.Marshal(qe)
			must(err)
			end := bytes.LastIndexByte(body, '}')
			if end < 0 {
				log.Fatalf("%s: QE Identity body is not an object", k)
			}
			body = append(append(append([]byte(nil), body[:end]...), []byte(`,"EnclaveIdentity":`)...), append(cp, body[end:]...)...)
			resp["body_base64"], err = json.Marshal(body)
			must(err)
			n++
		}
		c["responses"], _ = json.Marshal(resps)
		r.files[k], _ = json.Marshal(c)
	}
	if n == 0 {
		log.Fatal("the record's captures hold no QE Identity")
	}
}

// timestampsOf copies another record's timestamp files into r, replacing its own.
func (r *record) timestampsOf(other *record) {
	r.dropTimestamps()
	for k, b := range other.files {
		if strings.HasPrefix(k, "timestamps/") {
			r.files[k] = b
		}
	}
}

func (r *record) hasTimestamp() bool {
	for k := range r.files {
		if strings.HasPrefix(k, "timestamps/") {
			return true
		}
	}
	return false
}

func loadRecord(domainDir, domain, cert, quote string) *record {
	r := &record{domain: domain, files: map[string][]byte{}}
	base := filepath.Join(domainDir, cert, quote)
	for _, sub := range []string{"bundle", "collateral", "timestamps"} {
		ents, err := os.ReadDir(filepath.Join(base, sub))
		if sub == "timestamps" && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		must(err)
		for _, e := range ents {
			b, err := os.ReadFile(filepath.Join(base, sub, e.Name()))
			must(err)
			r.files[sub+"/"+e.Name()] = b
		}
	}
	if c, q := r.dirs(); c != cert || q != quote {
		log.Fatalf("%s/%s holds %s/%s", cert, quote, c, q)
	}
	return r
}

type gen struct {
	out   string
	blobs map[string]bool
}

func (g *gen) blob(b []byte) string {
	s := sha256.Sum256(b)
	h := hex.EncodeToString(s[:])
	if !g.blobs[h] {
		must(os.WriteFile(filepath.Join(g.out, "blobs", h), b, 0o644))
		g.blobs[h] = true
	}
	return "sha256:" + h
}

func (g *gen) vrecord(r *record) vrecord {
	v := vrecord{Files: map[string]string{}}
	for k, b := range r.files {
		v.Files[k] = g.blob(b)
	}
	v.Dir.CertSHA256, v.Dir.QuoteSHA256 = r.dirs()
	return v
}

func (g *gen) write(v vector) {
	b, err := json.MarshalIndent(v, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(g.out, v.Name+".json"), append(b, '\n'), 0o644))
	fmt.Println("wrote", v.Name)
}

// steps builds a step map from a 7-character code: p pass, f fail, i incomplete,
// s skipped.
func steps(code string) map[string]string {
	names := map[byte]string{'p': "pass", 'f': "fail", 'i': "incomplete", 's': "skipped"}
	m := map[string]string{}
	if len(code) != 6 {
		log.Fatalf("steps %q: want one letter for each of V1–V6", code)
	}
	for i := range len(code) {
		m[fmt.Sprintf("V%d", i+1)] = names[code[i]]
	}
	return m
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// base is a genuine record and what verifying it established.
type base struct {
	name    string
	rec     *record
	compose string // compose hash, from the archive's index.json
	release string
	dcap    string
	stamp   string // expected timestamp (§5.4)
}

func main() {
	archive := flag.String("archive", "", "records checkout (evidence branch)")
	out := flag.String("out", "", "output directory")
	trustedRoot := flag.String("sigstore-trusted-root", "", "Sigstore trusted_root.json to pin in the vectors (default: the snapshot embedded in client/provenance)")
	flag.Parse()
	if *archive == "" || *out == "" {
		log.Fatal("-archive and -out are required")
	}
	must(os.MkdirAll(filepath.Join(*out, "blobs"), 0o755))
	g := &gen{out: *out, blobs: map[string]bool{}}

	imgs, err := evidence.BuiltinOSImages()
	must(err)
	// Every allowlist entry for the gateway's image: there is one per VM shape, and the
	// records do not all run on the same one.
	var dstack065 []vimage
	for _, im := range imgs {
		if im.Name == "dstack-0.6.5" {
			dstack065 = append(dstack065, vimage{im.Name, hex.EncodeToString(im.BootChain.MRTD[:]),
				hex.EncodeToString(im.BootChain.RTMR1[:]), hex.EncodeToString(im.BootChain.RTMR2[:])})
		}
	}
	if len(dstack065) == 0 {
		log.Fatal("dstack-0.6.5 is not in the embedded OS-image allowlist")
	}
	otherImage := dstack065[0]
	otherImage.Name = "not-the-gateway-image"
	otherImage.RTMR2 = strings.Repeat("ab", 48)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	assets, err := release.FetchAllComposeAssets(ctx, release.Config{HTTP: release.NewHTTPClient(time.Minute)}, os.Stderr)
	must(err)
	releaseByTag := map[string][]byte{}
	for _, a := range assets {
		releaseByTag[a.Tag] = a.Content
	}
	rel := func(tag string) vrelease {
		c, ok := releaseByTag[tag]
		if !ok {
			log.Fatalf("no published release %s", tag)
		}
		return vrelease{Tag: tag, DockerComposeReleaseYML: g.blob(c)}
	}

	sigstoreRoot := provenance.EmbeddedTrustedRoot()
	if *trustedRoot != "" {
		sigstoreRoot, err = os.ReadFile(*trustedRoot)
		must(err)
	}

	// The expected values are written by hand: dcap is max(notBefore, timestamp, the
	// capture's latest Intel-signed date) (§7), stamp the earliest verified timestamp.
	// Each record was timestamped after its capture was issued, so dcap is the stamp.
	type src struct {
		name, domain, cert, quote, release, dcap, stamp string
	}
	srcs := []src{
		{"staging-side-c", "router-api-staging.0g.ai",
			"e129f3d41625f2b9fccf571ca94d532309a7f9c83718c864deadfa8c7042fcfd",
			"32f3691f019ea690996b93a33498044637243fecf8646f56605c93984d32b374",
			"release-2026.11.30.1", "2026-12-07T13:39:26Z", "2026-12-07T13:39:26Z"},
		{"staging-side-b", "router-api-staging.0g.ai",
			"05bd9f458eff6f6df0de3e5e0cf1c2a5bb84e688652a70809cbbdcd14c95c0ce",
			"ecad13ad2196d6c0752e881d849a85386bfb88b5ce902f078fa6b8bad3077627",
			"release-2026.12.03.1", "2026-12-07T13:39:24Z", "2026-12-07T13:39:24Z"},
		{"mainnet-side-b", "router-api.0g.ai",
			"0a1cf742c3c1403b45b738afd0bcea352a9cd991d71afd967be48eab25e37982",
			"7237e485cc03fdec46a41312b799051e043a6071856fb166570abbef43cdc0ec",
			"release-2026.12.03.1", "2026-12-07T13:47:41Z", "2026-12-07T13:47:41Z"},
	}

	var bases []base
	appCompose := map[string]map[string]string{} // domain → hash → blob
	for _, s := range srcs {
		domainDir := filepath.Join(*archive, "evidence", "dstack", s.domain)
		var idx struct {
			Records []struct {
				CertSHA256  string `json:"cert_sha256"`
				QuoteSHA256 string `json:"quote_sha256"`
				ComposeHash string `json:"compose_hash"`
			} `json:"records"`
		}
		b, err := os.ReadFile(filepath.Join(domainDir, "index.json"))
		must(err)
		must(json.Unmarshal(b, &idx))
		var compose string
		for _, r := range idx.Records {
			if r.CertSHA256 == s.cert && r.QuoteSHA256 == s.quote {
				compose = r.ComposeHash
			}
		}
		if compose == "" {
			log.Fatalf("%s: index.json has no compose hash for the record", s.name)
		}
		ac, err := os.ReadFile(filepath.Join(domainDir, "app-compose", compose+".json"))
		must(err)
		if appCompose[s.domain] == nil {
			appCompose[s.domain] = map[string]string{}
		}
		appCompose[s.domain][compose] = g.blob(ac)
		rec := loadRecord(domainDir, s.domain, s.cert, s.quote)
		if !rec.hasTimestamp() || s.stamp == "" {
			log.Fatalf("%s: a base record needs a timestamp on file and an expected stamp (§5.4)", s.name)
		}
		bases = append(bases, base{s.name, rec, compose, s.release, s.dcap, s.stamp})
	}

	full := func(b base) erecord {
		return erecord{Outcome: "pass", Steps: steps("pppppp"), ComposeHash: b.compose, MRConfigVersion: 3,
			Release: b.release, OSImage: "dstack-0.6.5", DCAPTime: b.dcap, Timestamp: b.stamp}
	}
	mk := func(name, desc string, b base, recs []*record, exp ...erecord) vector {
		v := vector{Name: name, Description: desc, Domain: b.rec.domain, CertSHA256: b.rec.leafSHA(),
			AppCompose:          map[string]string{b.compose: appCompose[b.rec.domain][b.compose]},
			Approval:            approval{Releases: []vrelease{rel(b.release)}, OSImages: dstack065},
			SigstoreTrustedRoot: g.blob(sigstoreRoot),
			Expect:              expect{Records: exp}}
		for _, r := range recs {
			v.Records = append(v.Records, g.vrecord(r))
		}
		return v
	}
	status := func(v vector, s string) vector { v.Expect.Status = s; return v }
	failRec := func(code string) erecord { return erecord{Outcome: "fail", Steps: steps(code)} }
	incRec := func(code string) erecord { return erecord{Outcome: "incomplete", Steps: steps(code)} }

	// Positives.
	for _, b := range bases {
		g.write(status(mk("positive-"+b.name,
			"A genuine version-3 record as archived, with the collateral captured when it was filed.",
			b, []*record{b.rec}, full(b)), "attested"))
	}

	b := bases[0]     // the record the mutations start from
	other := bases[1] // a second genuine record for the same domain

	// V1: the names.
	{
		r := b.rec.clone()
		r.certDir = other.rec.leafSHA()
		v := mk("v1-filed-under-another-certificate",
			"A genuine record filed under another certificate's SHA-256; verified as that certificate.",
			b, []*record{r}, failRec("fppppp"))
		v.CertSHA256 = r.certDir
		g.write(status(v, "attestation_failed"))
	}
	// V1: the manifest and the domain.
	{
		r := b.rec.clone()
		acct := r.files["bundle/acme-account.json"]
		acct = append(acct[:len(acct):len(acct)], ' ')
		r.files["bundle/acme-account.json"] = acct
		g.write(status(mk("v1-file-altered",
			"acme-account.json altered after archiving; the manifest (and so the binding) is unchanged.",
			b, []*record{r}, failRec("fppppp")), "attestation_failed"))
	}
	{
		r := b.rec.clone()
		r.appendManifestLine(`\` + strings.Repeat("0", 64) + `  escaped\nname`)
		g.write(status(mk("v1-manifest-escaped-name",
			"The manifest gains a GNU-escaped entry. V3 fails too: the quote binds the original manifest.",
			b, []*record{r}, failRec("fpfppp")), "attestation_failed"))
	}
	{
		r := b.rec.clone()
		r.appendManifestLine(strings.Repeat("0", 64) + "  ../escape")
		g.write(status(mk("v1-manifest-path-name",
			"The manifest gains an entry whose name is a path. V3 fails too.",
			b, []*record{r}, failRec("fpfppp")), "attestation_failed"))
	}
	{
		// The staging leaf, presented as a mainnet record: the file is renamed and the
		// manifest rewritten to match, so only the leaf's names are wrong (and the binding).
		r := b.rec.clone()
		old := r.certName()
		pemBytes := r.files[old]
		delete(r.files, old)
		manifest := strings.ReplaceAll(string(r.files["bundle/sha256sum.txt"]), "cert-"+r.domain+".pem", "cert-router-api.0g.ai.pem")
		r.files["bundle/sha256sum.txt"] = []byte(manifest)
		r.domain = "router-api.0g.ai"
		r.files[r.certName()] = pemBytes
		v := mk("v1-leaf-does-not-name-domain",
			"A staging bundle renamed as a router-api.0g.ai bundle: the leaf does not name the domain. V3 fails too.",
			b, []*record{r}, failRec("fpfppp"))
		v.Domain = "router-api.0g.ai"
		v.AppCompose = map[string]string{}
		v.Expect.Records[0].Steps["V6"] = "incomplete"
		g.write(status(v, "attestation_failed"))
	}
	// V2.
	{
		r := b.rec.clone()
		r.flipQuoteByte(640) // inside the quote's ECDSA signature
		g.write(status(mk("v2-signature-flipped",
			"One bit of the quote's signature flipped (byte 640 of the raw quote).",
			b, []*record{r}, failRec("pfpppp")), "attestation_failed"))
	}
	{
		r := b.rec.clone()
		r.dropCollateral()
		g.write(status(mk("v2-no-collateral",
			"A genuine record without a collateral capture: the quote cannot be verified offline.",
			b, []*record{r}, incRec("pipppp")), "attestation_incomplete"))
	}
	{
		r := b.rec.clone()
		r.dropTimestamps()
		g.write(status(mk("v2-no-timestamp",
			"A genuine record without a timestamp: nothing bounds when the quote was made, so its capture may predate it (§7).",
			b, []*record{r}, incRec("pipppp")), "attestation_incomplete"))
	}
	{
		r := b.rec.clone()
		r.timestampsOf(other.rec)
		g.write(status(mk("v2-timestamp-over-another-quote",
			"A genuine record carrying another record's timestamp, which does not sign its quote.json and so does not count.",
			b, []*record{r}, incRec("pipppp")), "attestation_incomplete"))
	}
	{
		r := b.rec.clone()
		r.copyQEIdentity()
		g.write(status(mk("v2-collateral-unsigned-copy",
			"The capture's QE Identity gains, after Intel's signed \"enclaveIdentity\", an unsigned \"EnclaveIdentity\" that accepts any QE's MISCSELECT and attributes. Intel's signature still holds over the signed member; the response repeats it, which Intel never does (§5.2).",
			b, []*record{r}, failRec("pfpppp")), "attestation_failed"))
	}
	// V3.
	{
		r := b.rec.clone()
		r.setBundleFile("extra.txt", []byte("added after the quote\n"), true)
		g.write(status(mk("v3-manifest-altered",
			"A file added to the bundle and its manifest after the quote: the bundle is consistent, the binding is not.",
			b, []*record{r}, failRec("ppfppp")), "attestation_failed"))
	}
	// V4.
	{
		v := mk("v4-os-image-not-approved",
			"A genuine record checked against an OS-image list without its image.",
			b, []*record{b.rec}, failRec("pppfpp"))
		v.Approval.OSImages = []vimage{otherImage}
		g.write(status(v, "attestation_failed"))
	}
	// V5.
	{
		r := b.rec.clone()
		r.editLastRTMR3Event()
		g.write(status(mk("v5-event-log-edited",
			"The last RTMR3 event's payload edited, so the log no longer replays. V6 cannot run without it. "+
				"The log is part of quote.json, so the record's timestamp no longer covers it and V2 is incomplete.",
			b, []*record{r}, failRec("pippfi")), "attestation_failed"))
	}
	// V6.
	{
		// A fixed release, not "the newest that does not match": that pick moves with
		// every release published, and the vector with it.
		const wrongTag = "release-2026.11.20.3"
		if bytes.Equal(releaseByTag[wrongTag], releaseByTag[b.release]) {
			log.Fatalf("%s has the same compose file as %s: the vector would pass", wrongTag, b.release)
		}
		wrong := rel(wrongTag)
		v := mk("v6-compose-matches-no-release",
			"A genuine record checked against a release list that does not contain its compose file.",
			b, []*record{b.rec}, failRec("pppppf"))
		v.Approval.Releases = []vrelease{wrong}
		v.Expect.Records[0].ComposeHash = b.compose
		g.write(status(v, "attestation_failed"))
	}
	{
		v := mk("v6-no-app-compose",
			"A genuine record whose app-compose is not on file: approval cannot be decided.",
			b, []*record{b.rec}, incRec("pppppi"))
		v.AppCompose = map[string]string{}
		g.write(status(v, "attestation_incomplete"))
	}
	// Aggregates.
	{
		forged := b.rec.clone()
		forged.flipQuoteByte(640)
		recs := []*record{forged, b.rec}
		v := mk("aggregate-forged-beside-genuine",
			"Two records for one certificate: one fails V2, one is genuine. The certificate is attested and the failing record is reported.",
			b, recs, failRec("pfpppp"), full(b))
		g.write(status(v, "attested"))
	}
	{
		v := mk("aggregate-no-record",
			"A certificate with no record on file.",
			b, nil)
		v.CertSHA256 = strings.Repeat("0", 64)
		v.Expect.Records = []erecord{}
		g.write(status(v, "no_record"))
	}

	// Drop blobs no vector references (from an earlier run).
	ents, _ := os.ReadDir(filepath.Join(*out, "blobs"))
	var stale []string
	for _, e := range ents {
		if !g.blobs[e.Name()] {
			stale = append(stale, e.Name())
			os.Remove(filepath.Join(*out, "blobs", e.Name()))
		}
	}
	sort.Strings(stale)
	if len(stale) > 0 {
		fmt.Println("removed unreferenced blobs:", strings.Join(stale, " "))
	}
}
