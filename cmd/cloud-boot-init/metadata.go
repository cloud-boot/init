package main

// Metadata-driven cmdline overrides.
//
// `cloudboot.metadata.url=<url>` (read at boot) points init at any
// HTTP/HTTPS endpoint that returns a JSON document of the form:
//
//	{
//	    "cloudboot": {
//	        "plan":    "registry.example.com/boot/production:latest",
//	        "target":  "primary",
//	        "cmdline": "ip=dhcp ...",
//	        "keymap":  "fr-mac",
//	        "menu":    "0",
//	        "exit":    "reboot"
//	    }
//	}
//
// Each key under `cloudboot` becomes a cmdline knob override:
// `plan` → `cloudboot.plan`, `target` → `cloudboot.target`, etc.
// Anything outside the `cloudboot` map is ignored, so this is safe
// to point at a richer payload (e.g. OpenStack's user_data when
// it carries non-cloudboot cloud-init directives alongside ours).
//
// Alternative form: if the body's first line is `#guest-init`, the
// payload is parsed as the HCL2 user-data that guest-init reads and
// the cloudboot block is looked up there instead. That lets a single
// user_data carry both the guest-init HCL (hostname, user, file,
// run, ...) and init's cloudboot knobs, so an operator need not
// maintain two parallel documents for one instance. See
// metadata_hcl.go for the HCL2 schema.
//
// The override pattern is "metadata wins over cmdline" — the
// operator pushes a config to the metadata service and the VM
// picks it up next boot without rebuilding the boot.iso. That's
// the whole point of metadata.
//
// Exceptions, each ignored with a warning in the log unless the
// image's command line allows it:
//   - `cosign`: needs `cloudboot.metadata.cosign=allow`;
//   - `image` and an empty `plan`, when the image holds a Cosign key:
//     need `cloudboot.metadata.image=allow`;
//   - `cmdline`, when the image holds a Cosign key: needs
//     `cloudboot.metadata.cmdline=allow`;
//   - `insecure`, when the image holds a Cosign key: needs
//     `cloudboot.metadata.insecure=allow`;
//   - an empty `dns`, when the image holds a Cosign key: nothing allows it.
//
// The document can set none of these four `metadata.*` keys itself.
//
// Auth: not handled here yet. For private metadata endpoints,
// pass a bearer token via `cloudboot.metadata.token=<...>` (sent
// as `Authorization: Bearer <token>`). A future iteration may
// add Keystone application-credential exchange so VMs can fetch
// a fresh token from OS_AUTH_URL using a long-lived AC id+secret
// stamped in vendor_data — see memory:uki-menu-then-reboot for
// the OpenStack roadmap.

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cloud-boot/init/internal/httpc"
)

// applyMetadataOverrides fetches the JSON document at url and
// applies its `cloudboot` block onto cmd. Returns nil on success
// (including the "no cloudboot block" case — a no-op is fine).
// Errors are NON-FATAL to the caller: a failed metadata fetch
// degrades to "use cmdline values" rather than refusing to boot.
func applyMetadataOverrides(url string, cmd map[string]string) error {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	// Bearer auth for private endpoints. The token can be
	// embedded in the iso cmdline OR (more typically) injected
	// by an outer service that proxies to a Keystone-protected
	// resource.
	if tok := cmd["cloudboot.metadata.token"]; tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := httpc.Do(httpc.New(10*time.Second), req)
	if err != nil {
		return fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("fetch %s: status %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	log.Printf("metadata: fetched %d bytes from %s", len(body), url)

	if hasHCL2Header(body) {
		return applyHCL2UserData(body, cmd)
	}

	var doc struct {
		Cloudboot map[string]string `json:"cloudboot"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("parse JSON: %w", err)
	}
	if len(doc.Cloudboot) == 0 {
		log.Printf("metadata: no `cloudboot` block in payload — nothing to override")
		return nil
	}
	policy := metadataPolicyOf(cmd)
	for k, v := range doc.Cloudboot {
		policy.override(cmd, "cloudboot."+k, v)
	}
	return nil
}

// cosignKeyPath is where cloud-boot-build writes the public key.
//
// A var rather than a const so tests can point it at a temp file.
var cosignKeyPath = "/etc/cosign.pub"

// metadataPolicy says which guarded keys a metadata document may set.
type metadataPolicy struct {
	cosign   bool // cosign
	image    bool // image, and an empty plan
	cmdline  bool // cmdline
	insecure bool // insecure
	emptyDNS bool // an empty dns
}

// metadataPolicyOf reads the policy from the image's command line. It must
// run before any key of the document is applied to cmd. Without a Cosign key
// nothing init boots is verified, so image, cmdline and insecure stay open; a
// key that cannot be read counts as present.
func metadataPolicyOf(cmd map[string]string) metadataPolicy {
	_, err := os.Stat(cosignKeyPath)
	noKey := os.IsNotExist(err)
	return metadataPolicy{
		cosign:   cmd["cloudboot.metadata.cosign"] == "allow",
		image:    noKey || cmd["cloudboot.metadata.image"] == "allow",
		cmdline:  noKey || cmd["cloudboot.metadata.cmdline"] == "allow",
		insecure: noKey || cmd["cloudboot.metadata.insecure"] == "allow",
		emptyDNS: noKey,
	}
}

// refusal returns why the document may not set key to v, or "" if it may.
func (p metadataPolicy) refusal(key, v string) string {
	const unless = "the image holds a Cosign key and its command line does not set "
	switch key {
	case "cloudboot.metadata.cosign", "cloudboot.metadata.image", "cloudboot.metadata.cmdline", "cloudboot.metadata.insecure":
		return "only the image's command line can set it"
	case "cloudboot.cosign":
		if !p.cosign {
			return "the image's command line does not set cloudboot.metadata.cosign=allow"
		}
	case "cloudboot.image":
		if !p.image {
			return unless + "cloudboot.metadata.image=allow"
		}
	case "cloudboot.plan":
		// Without a plan, init falls back to cloudboot.image.
		if v == "" && !p.image {
			return unless + "cloudboot.metadata.image=allow"
		}
	case "cloudboot.cmdline":
		if !p.cmdline {
			return unless + "cloudboot.metadata.cmdline=allow"
		}
	case "cloudboot.insecure":
		if !p.insecure {
			return unless + "cloudboot.metadata.insecure=allow"
		}
	case "cloudboot.dns":
		// The plan's dns applies when this one is empty.
		if v == "" && !p.emptyDNS {
			return "the image holds a Cosign key and an empty value would let the plan choose the resolvers"
		}
	}
	return ""
}

// override sets cmd[key] to v, or logs why the policy refuses it. Both
// document forms, JSON and HCL2, go through it.
func (p metadataPolicy) override(cmd map[string]string, key, v string) {
	if why := p.refusal(key, v); why != "" {
		log.Printf("metadata: WARNING: %s=%q ignored: %s", strings.TrimPrefix(key, "cloudboot."), v, why)
		return
	}
	if key == "cloudboot.cosign" && (v == "off" || v == "warn") {
		log.Printf("metadata: WARNING: cosign=%q weakens signature verification (allowed by cloudboot.metadata.cosign=allow)", v)
	}
	old := cmd[key]
	cmd[key] = v
	switch {
	case old == "":
		log.Printf("metadata: %s=%s (was unset)", key, logValue(key, v))
	case old != v:
		log.Printf("metadata: %s=%s (overrides cmdline %s)", key, logValue(key, v), logValue(key, old))
	}
}
