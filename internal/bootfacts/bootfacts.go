// Package bootfacts serialises a versioned snapshot of what init learnt
// about the host (DHCP lease, LLDP neighbour, resolved target, optional
// metadata pointer) into a JSON document the next kernel's guest-init
// reads on boot. The document is delivered by the same cpio.gz-concat
// channel init already uses for the apkovl overlay, and is namespaced
// at /cloud-boot/boot-facts.json inside the unpacked initramfs.
//
// Credentials are NEVER serialised. The package uses an allowlist of
// fields (not a denylist): only what Build() reads below can land in
// the output, and no entry of the cmdline map is copied wholesale.
// See [[cloud-boot/guest-init#11]] for the handoff design.
package bootfacts

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/cloud-boot/init/internal/lldp"
	"github.com/cloud-boot/init/internal/plan"
)

// LeaseInput is the subset of netconf.Config this package serialises.
// netconf.Config itself is linux-only (AF_PACKET), so bootfacts takes
// this platform-independent shape instead and the (linux) call site
// in cmd/cloud-boot-init builds it from netCfg.
type LeaseInput struct {
	Iface   string
	IP      net.IP
	Mask    net.IPMask
	Gateway net.IP
	DNS     []net.IP
}

// Version is the schema version string carried in every document. A
// future breaking shape bumps this; guest-init refuses an unknown
// version rather than best-effort parsing it.
const Version = "v1"

// FileName is the path inside the kexec'd kernel's initramfs where the
// document is exposed after the cpio.gz extra piece is unpacked.
const FileName = "cloud-boot/boot-facts.json"

// MaxBytes caps the JSON document before it is cpio-packed. Boot-facts
// is a facts payload, not a blob channel; a tight bound matches the
// bounded-input discipline already shipped on the reader side
// (hcl2eval.MaxInput) and keeps the next kernel's initramfs lean.
const MaxBytes = 64 << 10

// Document is the whole payload init writes for guest-init to read.
type Document struct {
	Version     string   `json:"version"`
	GeneratedAt string   `json:"generated_at"`
	Target      Target   `json:"target"`
	Lease       Lease    `json:"lease"`
	LLDP        *LLDP    `json:"lldp,omitempty"`
	Metadata    Metadata `json:"metadata"`
}

// Target carries the resolved plan target's identity. plan_digest is
// deliberately absent in v1; it needs plumbing through the OCI
// manifest path and is tracked as a follow-up.
//
// plan_ref names the plan the target was actually picked from: the
// innermost subplan after a jump, the absolute initramfs path for the
// embedded plan, absent when booting a bare cloudboot.image=.
type Target struct {
	Name    string `json:"name"`
	PlanRef string `json:"plan_ref,omitempty"`
}

// Lease captures the L3 settings the next kernel will be booted into.
// Fields match what cmdlineVars already exposes to the plan.
type Lease struct {
	Iface   string   `json:"iface,omitempty"`
	IP      string   `json:"ip,omitempty"`
	Netmask string   `json:"netmask,omitempty"`
	CIDR    string   `json:"cidr,omitempty"`
	Gateway string   `json:"gateway,omitempty"`
	DNS     []string `json:"dns,omitempty"`
}

// LLDP is the decoded subset of the upstream neighbour's LLDPDU. Null
// in the document when no neighbour frame arrived before resolveTarget.
type LLDP struct {
	ChassisID  string `json:"chassis_id,omitempty"`
	PortID     string `json:"port_id,omitempty"`
	SystemName string `json:"system_name,omitempty"`
	SystemDesc string `json:"system_desc,omitempty"`
}

// Metadata carries only the SOURCE URL of the metadata document (when
// cloudboot.metadata.url was set). The body itself is deliberately
// absent: guest-init re-fetches from the URL if it wants the body,
// which keeps the trust boundary at the network, not at the writer's
// filesystem.
type Metadata struct {
	SourceURL string `json:"source_url,omitempty"`
}

// Build assembles a Document from init's resolved state at the moment
// materialize() has returned. Only the allowlisted cmdline keys below
// are ever read; no entry of cmd is copied wholesale, which keeps
// bearer tokens, app-cred secrets and LUKS passphrases out of the
// payload by construction.
func Build(t *plan.Target, lease *LeaseInput, f *lldp.Facts, cmd map[string]string, now time.Time) Document {
	d := Document{
		Version:     Version,
		GeneratedAt: now.UTC().Format(time.RFC3339),
	}
	if t != nil {
		d.Target.Name = t.Name
		d.Target.PlanRef = scrubPlanRef(t.PlanRef)
	}
	if lease != nil {
		d.Lease.Iface = lease.Iface
		if lease.IP != nil {
			d.Lease.IP = lease.IP.String()
			if len(lease.Mask) > 0 {
				ones, _ := lease.Mask.Size()
				d.Lease.CIDR = fmt.Sprintf("%s/%d", d.Lease.IP, ones)
				if m := lease.Mask; len(m) == 4 {
					d.Lease.Netmask = fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
				}
			}
		}
		if lease.Gateway != nil {
			d.Lease.Gateway = lease.Gateway.String()
		}
		for _, ns := range lease.DNS {
			d.Lease.DNS = append(d.Lease.DNS, ns.String())
		}
	}
	if f != nil {
		d.LLDP = &LLDP{
			ChassisID:  f.ChassisID,
			PortID:     f.PortID,
			SystemName: f.SystemName,
			SystemDesc: f.SystemDesc,
		}
	}
	if raw := cmd["cloudboot.metadata.url"]; raw != "" {
		d.Metadata.SourceURL = scrubCredentials(raw)
	}
	return d
}

// parseURLFn is a seam: url.Parse is close to infallible for the
// shapes init sees on the kernel cmdline, so a test that wants to
// assert the err != nil branches of the two scrubbers substitutes this.
// See marshalFn below for the same pattern around json.MarshalIndent.
var parseURLFn = url.Parse

// scrubUserinfo strips any `user:password@` segment from a URL. A string
// that does not parse, or that carries no userinfo, is returned
// unchanged, so on its own this fails OPEN: only scrubCredentials, which
// parses the result again and drops what does not parse, may call it.
func scrubUserinfo(raw string) string {
	u, err := parseURLFn(raw)
	if err != nil {
		return raw
	}
	if u.User == nil {
		return raw
	}
	u.User = nil
	return u.String()
}

// scrubCredentials returns raw with any credential-bearing component
// removed: user:password@ userinfo (by scrubUserinfo), the query string
// (tokens, signed URLs), and the fragment (some providers smuggle bearer
// tokens there). The metadata URL is the documented LUKS-passphrase
// channel (see cmd/cloud-boot-init/disk_luks_linux.go), so any part of it
// may in practice carry a credential.
//
// The path is kept, so a secret placed IN the path (a capability URL such
// as https://host/<token>/user-data) is written through. The README says
// so where operators choose the URL.
//
// Fails CLOSED: on url.Parse error, or on a URL without a scheme (a
// bare `user:pass@host` parses with Opaque set and User lost), the
// input is dropped entirely rather than written through. The
// boot-facts document is persisted to the ESP via the rebootSink
// path, so a fail-open path would bleed credentials onto disk.
func scrubCredentials(raw string) string {
	u, err := parseURLFn(scrubUserinfo(raw))
	if err != nil {
		return ""
	}
	if u.Scheme == "" || u.Host == "" {
		return ""
	}
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	return u.String()
}

// scrubPlanRef applies scrubCredentials to a plan reference. OCI refs
// usually carry no scheme, which scrubCredentials drops, so one is lent
// for the parse and taken back after. An absolute path (the plan baked
// into the initramfs) is kept: oci.ParseRef refuses a leading "/", so it
// was never fetched as a remote ref. FuzzScrubPlanRef holds the two
// functions to that.
func scrubPlanRef(ref string) string {
	if strings.HasPrefix(ref, "/") {
		return ref
	}
	if strings.Contains(ref, "://") {
		return scrubCredentials(ref)
	}
	const lent = "https://"
	return strings.TrimPrefix(scrubCredentials(lent+ref), lent)
}

// marshalFn is a seam: the exported Marshal propagates its error so
// callers (and mutsweep) can observe the err != nil guard firing even
// though json.MarshalIndent is infallible for Document's field set.
var marshalFn = json.MarshalIndent

// Marshal returns the canonical JSON encoding of d and errors if the
// result exceeds MaxBytes.
func Marshal(d Document) ([]byte, error) {
	b, err := marshalFn(d, "", "  ")
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("boot-facts: %d bytes exceeds cap %d", len(b), MaxBytes)
	}
	return b, nil
}

// WriteFile writes the JSON document to path with 0600 permissions
// (root-only; the next kernel's initramfs is single-tenant), enforcing
// the MaxBytes cap before the write.
func WriteFile(path string, d Document) error {
	b, err := Marshal(d)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
