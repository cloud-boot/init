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
	target := &plan.Target{Name: "ubuntu-24.04", PlanRef: cmd["cloudboot.plan"]}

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

func TestScrubCredentialsFailsClosedOnParseError(t *testing.T) {
	// Seam test: force parseURLFn to return a non-nil URL together
	// with an error. If the err != nil guard in scrubCredentials is
	// removed, the function would fall through, strip userinfo on the
	// seeded URL and return a non-empty string, which this test
	// catches by assertion (not by the panic that a bare nil u would
	// trigger at u.Scheme below).
	saved := parseURLFn
	defer func() { parseURLFn = saved }()
	parseURLFn = func(string) (*url.URL, error) {
		return &url.URL{Scheme: "https", User: url.User("alice"), Host: "meta.example", Path: "/latest"}, errors.New("forced parse error")
	}
	if got := scrubCredentials("anything"); got != "" {
		t.Fatalf("scrubCredentials with forced parse error = %q, want empty (fail-closed)", got)
	}
	// scrubUserinfo hands an unparseable string back as it came;
	// scrubCredentials is what drops it.
	if got := scrubUserinfo("anything"); got != "anything" {
		t.Fatalf("scrubUserinfo with forced parse error = %q, want the input unchanged", got)
	}
}

// TestScrubUserinfoLeavesACleanURLUntouched uses an upper-case scheme,
// which url.URL.String would lower: a rewrite of a URL that carries no
// userinfo shows as a changed string.
func TestScrubUserinfoLeavesACleanURLUntouched(t *testing.T) {
	const raw = "HTTPS://meta.example/latest"
	if got := scrubUserinfo(raw); got != raw {
		t.Fatalf("scrubUserinfo(%q) = %q, want it unchanged", raw, got)
	}
}

// TestBuildStripsCredentialsFromMetadataURL asserts that a pasted
// user:password@ segment is dropped from cloudboot.metadata.url before
// the URL lands in the on-disk boot-facts document.
func TestBuildStripsCredentialsFromMetadataURL(t *testing.T) {
	cmd := map[string]string{
		"cloudboot.metadata.url": "https://alice:s3cret@meta.example/latest",
	}
	d := Build(nil, nil, nil, cmd, time.Unix(0, 0))
	if d.Metadata.SourceURL == "" {
		t.Fatalf("metadata URL dropped unexpectedly for a well-formed input")
	}
	if got := d.Metadata.SourceURL; got != "https://meta.example/latest" {
		t.Errorf("Metadata.SourceURL = %q, want \"https://meta.example/latest\"", got)
	}
}

// TestBuildStripsQueryStringFromMetadataURL covers the token-in-query
// vector: provider metadata URLs in the wild carry pre-signed query
// strings (?token=..., ?X-Amz-Signature=...) that would land verbatim
// in boot-facts if only the userinfo were scrubbed. The metadata URL
// is the LUKS-passphrase channel (disk_luks_linux.go), so any query
// string is credential-class.
func TestBuildStripsQueryStringFromMetadataURL(t *testing.T) {
	cmd := map[string]string{
		"cloudboot.metadata.url": "https://meta.example/latest?token=abc.def.ghi&sig=zzz",
	}
	d := Build(nil, nil, nil, cmd, time.Unix(0, 0))
	if got := d.Metadata.SourceURL; got != "https://meta.example/latest" {
		t.Errorf("Metadata.SourceURL = %q, want \"https://meta.example/latest\" (query dropped)", got)
	}
}

// TestBuildStripsFragmentFromMetadataURL covers tokens smuggled in
// the URL fragment, which servers never see but which a document on
// disk would preserve forever.
func TestBuildStripsFragmentFromMetadataURL(t *testing.T) {
	cmd := map[string]string{
		"cloudboot.metadata.url": "https://meta.example/latest#access_token=zzz",
	}
	d := Build(nil, nil, nil, cmd, time.Unix(0, 0))
	if got := d.Metadata.SourceURL; got != "https://meta.example/latest" {
		t.Errorf("Metadata.SourceURL = %q, want \"https://meta.example/latest\" (fragment dropped)", got)
	}
}

// TestBuildDropsMalformedMetadataURL exercises the fail-closed branch
// of scrubCredentials. An unparsable URL must NOT be written through:
// a credential pasted into a malformed string (e.g. an unescaped %
// in the userinfo segment) would otherwise reach disk verbatim.
func TestBuildDropsMalformedMetadataURL(t *testing.T) {
	cmd := map[string]string{
		"cloudboot.metadata.url": "https://user:S3CRET%zz@meta.example/latest",
	}
	d := Build(nil, nil, nil, cmd, time.Unix(0, 0))
	if d.Metadata.SourceURL != "" {
		t.Errorf("Metadata.SourceURL = %q, want \"\" on unparsable input (fail-closed)", d.Metadata.SourceURL)
	}
}

// TestScrubCredentialsFailsClosedOnBareHost covers inputs that
// url.Parse accepts but which are NOT absolute URLs: e.g. "host:port"
// parses with Opaque set and Host empty, which would print as "host:"
// if returned. Fail closed instead.
func TestScrubCredentialsFailsClosedOnBareHost(t *testing.T) {
	for _, in := range []string{
		"",
		"no-scheme/path",
		"//example.com/latest",
	} {
		if got := scrubCredentials(in); got != "" {
			t.Errorf("scrubCredentials(%q) = %q, want \"\" (fail closed on non-absolute)", in, got)
		}
	}
}

// TestScrubCredentialsPreservesClean asserts the happy path: a plain
// absolute URL with no credentials passes through unchanged, so the
// scrubber never disables a legitimate metadata pointer.
func TestScrubCredentialsPreservesClean(t *testing.T) {
	in := "https://meta.example/latest"
	if got := scrubCredentials(in); got != in {
		t.Errorf("scrubCredentials(%q) = %q, want unchanged", in, got)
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
