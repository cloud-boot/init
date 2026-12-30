package main

import (
	"log"
	"os"
	"strings"
	"sync"

	"github.com/cloud-boot/init/pkg/oci"
)

// credentialHostsKey lists the registries that may receive the registry
// credentials. It starts with "rd.", so a metadata document, whose keys all get
// the "cloudboot." prefix, cannot set it.
const credentialHostsKey = "rd.cloudboot.hosts"

// credentialHosts is the set of registries that may receive the registry
// credentials. The nil value allows every registry.
type credentialHosts struct {
	any  bool // no Cosign key, or rd.cloudboot.hosts holds "*"
	refs []*oci.Ref
}

// credentialHostsOf reads the set from the image's command line: the
// registries of cloudboot.plan and cloudboot.image, plus those listed in
// rd.cloudboot.hosts. It must run before a metadata document is applied to cmd.
// Every registry is in the set when the image holds no Cosign key; a key that
// cannot be read counts as present, as in metadataPolicyOf.
func credentialHostsOf(cmd map[string]string) *credentialHosts {
	if _, err := os.Stat(cosignKeyPath); os.IsNotExist(err) {
		return &credentialHosts{any: true}
	}
	h := &credentialHosts{}
	// A reference that does not parse allows nothing; pulling it reports why.
	for _, key := range []string{"cloudboot.plan", "cloudboot.image"} {
		if ref, err := oci.ParseRef(cmd[key]); err == nil {
			h.refs = append(h.refs, ref)
		}
	}
	for _, host := range strings.Split(cmd[credentialHostsKey], ",") {
		host = strings.TrimSpace(host)
		if host == "*" {
			h.any = true
			continue
		}
		// ParseRef gives a listed registry the scheme a reference to it has.
		if ref, err := oci.ParseRef(host + "/"); err == nil {
			h.refs = append(h.refs, ref)
		}
	}
	return h
}

// allows reports whether ref's registry is in the set. One listed for https
// gets the credentials over plain HTTP only if insecure is set.
func (h *credentialHosts) allows(ref *oci.Ref, insecure bool) bool {
	if h == nil || h.any {
		return true
	}
	for _, r := range h.refs {
		if strings.EqualFold(r.Host, ref.Host) && (ref.Scheme == "https" || r.Scheme == "http" || insecure) {
			return true
		}
	}
	return false
}

// clientAfterMetadata applies the metadata document, if the command line names
// one, to cmd, then returns the registry client. Both are done here because of
// their order: the image's command line decides which registries may receive the
// credentials, so it is read before the document changes cmd.
//
// A failed metadata fetch is logged, and boot goes on with cmd as it was.
func clientAfterMetadata(cmd map[string]string) *oci.Client {
	hosts := credentialHostsOf(cmd)
	if mdURL := cmd["cloudboot.metadata.url"]; mdURL != "" {
		if err := applyMetadataOverrides(mdURL, cmd); err != nil {
			log.Printf("metadata: %v (continuing with cmdline values)", err)
		}
	}
	return newClient(cmd, hosts)
}

func newClient(cmd map[string]string, hosts *credentialHosts) *oci.Client {
	c := oci.NewClient()
	if u, ok := cmd["rd.cloudboot.user"]; ok {
		c.Username = u
	}
	if p, ok := cmd["rd.cloudboot.pass"]; ok {
		c.Password = p
	}
	// cloudboot.metadata.token (cmdline or set by the Keystone AC
	// exchange earlier in main) doubles as the OCI registry bearer
	// when the registry is Keystone-protected (Harbor with the
	// keystone-auth plugin, Glance container artifacts behind a
	// proxy, …). The token is shared across every host the plan
	// references that hosts allows: it represents one VM identity.
	if tok, ok := cmd["cloudboot.metadata.token"]; ok && tok != "" {
		c.BearerToken = tok
	}
	insecure := cmd["cloudboot.insecure"] == "1"
	var warned sync.Map // layers are pulled in parallel
	c.AllowCredentials = func(ref *oci.Ref) bool {
		if hosts.allows(ref, insecure) {
			return true
		}
		// ref.Host can be "user:password@host", from a badly written reference.
		host := ref.Host[strings.LastIndex(ref.Host, "@")+1:]
		base := ref.Scheme + "://" + host
		if _, done := warned.LoadOrStore(base, true); !done {
			log.Printf("registry: WARNING: credentials not sent to %s: the image holds a Cosign key and its command line does not name this registry in cloudboot.plan, cloudboot.image or %s", base, credentialHostsKey)
		}
		return false
	}
	return c
}
