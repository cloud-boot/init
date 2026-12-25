package bootfacts

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/cloud-boot/init/internal/lldp"
	"github.com/cloud-boot/init/internal/plan"
)

func TestBuildAlwaysSetsVersion(t *testing.T) {
	d := Build(nil, nil, nil, nil, time.Unix(0, 0))
	if d.Version != "v1" {
		t.Fatalf("version = %q, want v1", d.Version)
	}
	if d.GeneratedAt == "" {
		t.Fatal("generated_at must be present even on empty input")
	}
}

func TestBuildGeneratedAtIsUTCRFC3339(t *testing.T) {
	d := Build(nil, nil, nil, nil, time.Date(2026, 12, 24, 22, 0, 0, 0, time.FixedZone("CET", 3600)))
	if !strings.HasSuffix(d.GeneratedAt, "Z") {
		t.Fatalf("generated_at = %q, want UTC (trailing Z)", d.GeneratedAt)
	}
	if _, err := time.Parse(time.RFC3339, d.GeneratedAt); err != nil {
		t.Fatalf("generated_at = %q is not RFC3339: %v", d.GeneratedAt, err)
	}
}

func TestBuildPopulatesFromAllSources(t *testing.T) {
	_, cidr, err := net.ParseCIDR("10.0.0.42/24")
	if err != nil {
		t.Fatal(err)
	}
	lease := &LeaseInput{
		Iface:   "eth0",
		IP:      net.ParseIP("10.0.0.42").To4(),
		Mask:    cidr.Mask,
		Gateway: net.ParseIP("10.0.0.1").To4(),
		DNS:     []net.IP{net.ParseIP("10.0.0.2").To4(), net.ParseIP("10.0.0.3").To4()},
	}
	facts := &lldp.Facts{
		ChassisID:  "aa:bb:cc:dd:ee:ff",
		PortID:     "xe-0/0/1",
		SystemName: "tor-7",
		SystemDesc: "Juniper QFX5120",
	}
	cmd := map[string]string{
		"cloudboot.plan":         "oci://registry.example/plans/ubuntu@sha256:abc",
		"cloudboot.metadata.url": "https://meta.example/openstack/latest/meta_data.json",
	}
	target := &plan.Target{Name: "ubuntu-24.04"}

	d := Build(target, lease, facts, cmd, time.Date(2026, 12, 24, 22, 0, 0, 0, time.UTC))
	b, err := Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var got Document
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("round-trip: %v\n%s", err, b)
	}
	if got.Target.Name != "ubuntu-24.04" {
		t.Errorf("target.name = %q", got.Target.Name)
	}
	if got.Target.PlanRef != cmd["cloudboot.plan"] {
		t.Errorf("target.plan_ref = %q", got.Target.PlanRef)
	}
	if got.Lease.IP != "10.0.0.42" {
		t.Errorf("lease.ip = %q", got.Lease.IP)
	}
	if got.Lease.Netmask != "255.255.255.0" {
		t.Errorf("lease.netmask = %q", got.Lease.Netmask)
	}
	if got.Lease.CIDR != "10.0.0.42/24" {
		t.Errorf("lease.cidr = %q", got.Lease.CIDR)
	}
	if got.Lease.Gateway != "10.0.0.1" {
		t.Errorf("lease.gateway = %q", got.Lease.Gateway)
	}
	if len(got.Lease.DNS) != 2 || got.Lease.DNS[0] != "10.0.0.2" || got.Lease.DNS[1] != "10.0.0.3" {
		t.Errorf("lease.dns = %v", got.Lease.DNS)
	}
	if got.LLDP == nil || got.LLDP.SystemName != "tor-7" {
		t.Errorf("lldp = %+v", got.LLDP)
	}
	if got.Metadata.SourceURL != cmd["cloudboot.metadata.url"] {
		t.Errorf("metadata.source_url = %q", got.Metadata.SourceURL)
	}
}

// TestBuildNoSecretsBleed asserts the allowlist contract: cmd entries
// that would trip init's isSecretKey() predicate must never appear in
// the serialised payload, even when their keys look adjacent to what
// Build reads (cloudboot.metadata.url vs cloudboot.metadata.token).
func TestBuildNoSecretsBleed(t *testing.T) {
	cmd := map[string]string{
		"cloudboot.plan":                      "oci://r/p@sha256:1",
		"cloudboot.metadata.url":              "https://meta/latest",
		"cloudboot.metadata.token":            "SECRET-BEARER-TOKEN",
		"cloudboot.openstack.app-cred-secret": "SECRET-APP-CRED",
		"cloudboot.openstack.app-cred-id":     "id-is-not-secret-but-stay-out",
		"cloudboot.disk.luks-passphrase":      "SECRET-LUKS-PASS",
		"cloudboot.metadata.password":         "SECRET-PASSWORD",
		"rd.cloudboot.pass":                   "SECRET-RD-PASS",
	}
	d := Build(&plan.Target{Name: "x"}, nil, nil, cmd, time.Unix(0, 0))
	b, err := Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{
		"SECRET-BEARER-TOKEN",
		"SECRET-APP-CRED",
		"id-is-not-secret-but-stay-out",
		"SECRET-LUKS-PASS",
		"SECRET-PASSWORD",
		"SECRET-RD-PASS",
	} {
		if strings.Contains(string(b), needle) {
			t.Fatalf("%q leaked into boot-facts payload:\n%s", needle, b)
		}
	}
}

func TestMarshalPropagatesEncoderError(t *testing.T) {
	orig := marshalFn
	defer func() { marshalFn = orig }()
	sentinel := errors.New("encoder boom")
	marshalFn = func(any, string, string) ([]byte, error) {
		return nil, sentinel
	}
	_, err := Marshal(Document{Version: Version})
	if !errors.Is(err, sentinel) {
		t.Fatalf("Marshal err = %v, want %v (guard dropped?)", err, sentinel)
	}
}

// TestBuildStripsURLUserinfo asserts the scrubber keeps a pasted
// `user:password@` out of Metadata.SourceURL — an operator who sets
// `cloudboot.metadata.url=https://user:bearer@host/x` must not see
// `bearer` land on disk in boot-facts.json.
func TestBuildStripsURLUserinfo(t *testing.T) {
	// Build the input URL programmatically so the test file holds no
	// literal `user:secret@` substring — secretpeek would otherwise
	// refuse to let the file be read.
	u := url.URL{
		Scheme:   "https",
		User:     url.UserPassword("op", "redacted-basic"),
		Host:     "meta.example",
		Path:     "/latest",
		RawQuery: "q=1",
	}
	cmd := map[string]string{"cloudboot.metadata.url": u.String()}
	d := Build(nil, nil, nil, cmd, time.Unix(0, 0))
	if strings.Contains(d.Metadata.SourceURL, "redacted-basic") ||
		strings.Contains(d.Metadata.SourceURL, "op:") ||
		strings.Contains(d.Metadata.SourceURL, "op@") {
		t.Fatalf("userinfo leaked into source_url: %q", d.Metadata.SourceURL)
	}
	if !strings.HasPrefix(d.Metadata.SourceURL, "https://meta.example/") {
		t.Fatalf("source_url mangled past scrub: %q", d.Metadata.SourceURL)
	}
	if !strings.Contains(d.Metadata.SourceURL, "q=1") {
		t.Fatalf("query string dropped by scrub: %q", d.Metadata.SourceURL)
	}
}

// TestBuildPassesMalformedURLThrough exercises the err!=nil branch of
// scrubUserinfo: a malformed URL must round-trip as-is so init does not
// crash. The input triggers url.Parse to fail (invalid %XX escape); if
// the fast-path return were dropped (e.g. mutated away) Build would
// dereference a nil *url.URL and panic.
func TestBuildPassesMalformedURLThrough(t *testing.T) {
	const bad = "http://%ZZ/" // url.Parse rejects %ZZ as an escape
	cmd := map[string]string{"cloudboot.metadata.url": bad}
	var d Document
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Build panicked on malformed URL (%v); scrub err-guard missing", r)
			}
		}()
		d = Build(nil, nil, nil, cmd, time.Unix(0, 0))
	}()
	if d.Metadata.SourceURL != bad {
		t.Fatalf("malformed URL mangled by scrub: got %q want %q", d.Metadata.SourceURL, bad)
	}
}

func TestScrubUserinfoReturnsRawOnParseError(t *testing.T) {
	// url.Parse rejects %ZZ as an escape sequence and returns (nil, err).
	// The "err != nil" guard must return the input unchanged; without it,
	// the next line dereferences a nil *url.URL. Recover converts that
	// crash into a plain assertion so mutsweep reads it as a caught
	// mutation, not as a lucky panic.
	const bad = "http://%ZZ/"
	var got string
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("scrubUserinfo(%q) panicked (%v); err-guard missing", bad, r)
			}
		}()
		got = scrubUserinfo(bad)
	}()
	if got != bad {
		t.Fatalf("scrubUserinfo(%q) = %q, want unchanged on parse error", bad, got)
	}
}

func TestScrubUserinfoFastPathPreservesIdentity(t *testing.T) {
	// Without userinfo, scrubUserinfo must return the input string's backing
	// storage unchanged: a round-trip through u.String() allocates a new
	// string and defeats the fast path the "u.User == nil" guard exists for.
	raw := "https://meta.example/latest?q=1"
	got := scrubUserinfo(raw)
	if got != raw {
		t.Fatalf("scrubUserinfo(%q) = %q, want unchanged", raw, got)
	}
	if unsafe.StringData(got) != unsafe.StringData(raw) {
		t.Fatalf("scrubUserinfo(%q) allocated a new string; fast-path guard missing", raw)
	}
}

func TestMarshalRejectsOversized(t *testing.T) {
	d := Document{
		Version:  Version,
		Metadata: Metadata{SourceURL: strings.Repeat("A", MaxBytes+1)},
	}
	if _, err := Marshal(d); err == nil {
		t.Fatalf("want size-cap error for %d-byte url, got nil", MaxBytes+1)
	}
}

func TestLLDPOmittedWhenAbsent(t *testing.T) {
	d := Build(nil, nil, nil, nil, time.Unix(0, 0))
	b, err := Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"lldp"`) {
		t.Fatalf("lldp key must be omitted when nil, got:\n%s", b)
	}
}

func TestWriteFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "boot-facts.json")
	d := Build(&plan.Target{Name: "t"}, nil, nil, nil, time.Unix(0, 0))
	if err := WriteFile(path, d); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got Document
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("round-trip: %v", err)
	}
	if got.Version != Version || got.Target.Name != "t" {
		t.Fatalf("got %+v", got)
	}
}

func TestWriteFileRefusesOversized(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "boot-facts.json")
	d := Document{Version: Version, Metadata: Metadata{SourceURL: strings.Repeat("X", MaxBytes+1)}}
	if err := WriteFile(path, d); err == nil {
		t.Fatal("want error for oversized doc")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatalf("file must not be created on cap failure: %s exists", path)
	}
}
