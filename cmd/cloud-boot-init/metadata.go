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
// One exception: `cosign` is ignored, with a warning in the log,
// unless the image's command line holds `cloudboot.metadata.cosign=allow`.
// The document cannot set `metadata.cosign` itself.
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
	"time"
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
	c := &http.Client{Timeout: 10 * time.Second}
	resp, err := c.Do(req)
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
	allowCosign := cmd["cloudboot.metadata.cosign"] == "allow"
	for k, v := range doc.Cloudboot {
		full := "cloudboot." + k
		switch {
		case full == "cloudboot.metadata.cosign":
			log.Printf("metadata: WARNING: metadata.cosign=%q ignored: only the image's command line can set it", v)
			continue
		case full == "cloudboot.cosign" && !allowCosign:
			log.Printf("metadata: WARNING: cosign=%q ignored: the image's command line does not set cloudboot.metadata.cosign=allow", v)
			continue
		case full == "cloudboot.cosign" && (v == "off" || v == "warn"):
			log.Printf("metadata: WARNING: cosign=%q weakens signature verification (allowed by cloudboot.metadata.cosign=allow)", v)
		}
		old := cmd[full]
		cmd[full] = v
		if old == "" {
			log.Printf("metadata: %s=%s (was unset)", full, logValue(full, v))
		} else if old != v {
			log.Printf("metadata: %s=%s (overrides cmdline %s)", full, logValue(full, v), logValue(full, old))
		}
	}
	return nil
}
