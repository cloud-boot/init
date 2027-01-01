// Package oci is a minimal OCI Distribution Spec v2 client: enough to pull a
// manifest and its blobs (with optional bearer/basic auth), and to push a
// manifest with its blobs.
package oci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"golang.org/x/net/http2"

	"github.com/cloud-boot/init/internal/httpc"
)

// Custom artifact media types for kernel/initrd/cmdline/modules/plan blobs.
const (
	MediaTypeConfig  = "application/vnd.cloud-boot.boot.config.v1+json"
	MediaTypeKernel  = "application/vnd.cloud-boot.kernel.v1"
	MediaTypeInitrd  = "application/vnd.cloud-boot.initrd.v1"
	MediaTypeCmdline = "application/vnd.cloud-boot.cmdline.v1"
	MediaTypeModules = "application/vnd.cloud-boot.modules.v1.cpio+gzip"
	// MediaTypeModloop carries a raw squashfs blob (Alpine's
	// modloop-virt or any distro equivalent). cloud-boot-init exposes
	// it as `modloop=<oci-blob-url>` on the target kernel's cmdline so
	// the init script can wget + loop-mount it. The squashfs stays in
	// the registry — no client-side download.
	MediaTypeModloop = "application/vnd.cloud-boot.modloop.v1+squashfs"
	// MediaTypeApkovl carries an Alpine apkovl (system overlay tar.gz).
	// cloud-boot-init injects `apkovl=<oci-blob-url>` into the target
	// kernel's cmdline so Alpine's init can wget + untar it over the
	// new root, then apk-installs the packages listed in
	// etc/apk/world. The overlay turns a barebones netboot kernel into
	// a fully-functional Alpine system at first boot.
	MediaTypeApkovl = "application/vnd.cloud-boot.apkovl.v1+tar.gz"
	// MediaTypeSquashfs carries Debian / Ubuntu live's
	// `filesystem.squashfs` (or any distro equivalent — Kali, Tails,
	// Mint use the same shape). cloud-boot-init exposes it as
	// `fetch=<oci-blob-url>` on the target kernel's cmdline so
	// live-boot's initrd (Debian's `live-boot` package) downloads it
	// at switch_root time and loop-mounts it as the read-only rootfs.
	// Squashfs stays in the registry — no client-side download.
	MediaTypeSquashfs = "application/vnd.cloud-boot.squashfs.v1"
	MediaTypePlan     = "application/vnd.cloud-boot.plan.v1+hcl"
)

// Limits on what a server can make init hold in memory. init is PID 1 with no
// swap: running out of memory there is a kernel panic. 4 MiB is the manifest
// size the distribution spec asks registries to accept.
const (
	maxManifestBytes = 4 << 20
	maxTokenBytes    = 1 << 20
	// MaxSmallBlobBytes bounds the blobs PullSmallBlob returns.
	MaxSmallBlobBytes = 4 << 20
)

// Ref describes a fully-parsed image reference.
type Ref struct {
	Scheme    string // http or https, in lower case
	Host      string // host[:port]
	Repo      string // name/space
	Reference string // tag or digest
}

// ParseRef parses "registry.example.com/path/to/repo:tag" or "@digest".
// http:// or https:// can be explicit; otherwise https is assumed
// unless host is localhost or 127.0.0.1.
//
// The scheme and the host are returned in lower case, so that the rest of init
// can compare them as they are. The repository and the tag keep their case.
//
// A leading "/" is refused: it is a local path, never a registry. Without
// this, "/x://127.0.0.1/r:t" would parse with scheme "/x", which the
// localhost rule (or cloudboot.insecure=1) then replaces with a working
// one. internal/bootfacts relies on it to keep absolute paths verbatim.
func ParseRef(s string) (*Ref, error) {
	if strings.HasPrefix(s, "/") {
		return nil, errors.New("image reference starts with \"/\": a local path, not a registry")
	}
	scheme := "https"
	if i := strings.Index(s, "://"); i >= 0 {
		scheme = strings.ToLower(s[:i])
		s = s[i+3:]
	}
	slash := strings.Index(s, "/")
	if slash < 0 {
		// Not quoted: "user:password@host" also ends up here.
		return nil, errors.New("image reference without a repository, want host/repository:tag")
	}
	host, rest := lowerHost(s[:slash]), s[slash+1:]
	if isLocalHost(host) {
		if !strings.HasPrefix(s, "https") {
			scheme = "http"
		}
	}

	repo := rest
	ref := "latest"
	if i := strings.Index(rest, "@"); i >= 0 {
		repo, ref = rest[:i], rest[i+1:]
		// Only a digest follows "@". Anything else can be the end of
		// "user:password@host/..." with a "/" in the password, whose start
		// is then in host and would be printed by a connection error.
		if err := digest.Digest(ref).Validate(); err != nil {
			return nil, fmt.Errorf("image reference: no digest after \"@\": %w", err)
		}
	} else if i := strings.LastIndex(rest, ":"); i >= 0 {
		repo, ref = rest[:i], rest[i+1:]
	}
	return &Ref{Scheme: scheme, Host: host, Repo: repo, Reference: ref}, nil
}

// lowerHost returns host in lower case, except the two parts whose case counts:
// a "user:password@" before the name, and the zone of an IPv6 address, which is
// the name of a network interface ("[fe80::1%25Eth0]").
func lowerHost(host string) string {
	start, end := strings.LastIndex(host, "@")+1, len(host)
	if i := strings.Index(host[start:], "%"); i >= 0 {
		end = start + i
	}
	return host[:start] + strings.ToLower(host[start:end]) + host[end:]
}

// isLocalHost reports whether host is exactly localhost or 127.0.0.1, with
// or without a numeric port. Those two are fetched over plain HTTP, so a
// name that merely starts the same way ("localhost.example.net",
// "127.0.0.1.example.net", "localhost:x@example.net") must not match.
func isLocalHost(host string) bool {
	name, port, _ := strings.Cut(host, ":")
	return (name == "localhost" || name == "127.0.0.1") &&
		strings.Trim(port, "0123456789") == ""
}

func (r *Ref) base() string { return fmt.Sprintf("%s://%s/v2/%s", r.Scheme, r.Host, r.Repo) }

// Client is an OCI v2 client.
type Client struct {
	// HTTP sends the requests. The one NewClient sets refuses to repeat
	// credentials over http after a redirect from https; a replacement has
	// to do it with its own CheckRedirect.
	HTTP     *http.Client
	Username string
	Password string

	// BearerToken, when non-empty, is sent as
	// `Authorization: Bearer <BearerToken>` on every request,
	// short-circuiting the Docker Registry V2 token negotiation.
	// Use case: the operator already has a token from an external
	// auth flow (e.g. Keystone application-credential exchange)
	// and wants the OCI client to reuse it across all registry
	// hosts the plan references. Empty = fall through to the
	// existing per-host fetchBearer / Basic auth paths.
	BearerToken string

	// AllowCredentials, when non-nil, says whether Username, Password and
	// BearerToken may be used for ref. When it says no, ref is requested
	// anonymously. It is called for every request made while one of the three
	// is set, from several goroutines at once if the client is used that way.
	// nil allows every registry.
	//
	// It decides on the registry the reference names. For a _service._proto
	// name that includes the servers its SRV records list, and for any
	// registry the token server it asks clients to log in to. It does not decide
	// on redirects: AllowRedirect does.
	AllowCredentials func(ref *Ref) bool

	// AllowRedirect, when non-nil, says whether the credentials may go to a
	// server reached by a redirect to another scheme, host or port. It gets a
	// Ref that has only the Scheme and Host redirected to, and is called like
	// AllowCredentials. nil refuses every such server, as the OCI distribution
	// spec asks of a client not configured otherwise.
	//
	// Accepting sends the credentials on only for the same host name or a
	// subdomain of it: net/http never repeats them to another name. For any
	// name, it lets the server choose the token server to log in to.
	AllowRedirect func(to *Ref) bool

	tokens     *tokenCache
	anonTokens *tokenCache // for tokens got without credentials
}

// tokenCache holds the negotiated bearer token of each host. Layers are pulled
// in parallel, so it is locked.
type tokenCache struct {
	mu     sync.Mutex
	byHost map[string]string
}

func newTokenCache() *tokenCache {
	return &tokenCache{byHost: map[string]string{}}
}

// get works on a nil cache, that of a Client not made by NewClient.
func (t *tokenCache) get(host string) (string, bool) {
	if t == nil {
		return "", false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	tok, ok := t.byHost[host]
	return tok, ok
}

func (t *tokenCache) set(host, tok string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.byHost[host] = tok
}

// clientFor returns the client to use for ref: c, or a copy without the
// credentials if AllowCredentials refuses them. The copy has its own token
// cache: c.tokens is keyed by host alone, and a token got with the credentials
// over https must not be sent to the same host over http.
func (c *Client) clientFor(ref *Ref) *Client {
	if c.AllowCredentials == nil || c.Username == "" && c.Password == "" && c.BearerToken == "" || c.AllowCredentials(ref) {
		return c
	}
	anon := *c
	anon.Username, anon.Password, anon.BearerToken = "", "", ""
	anon.tokens = c.anonTokens
	return &anon
}

// credentialsFollow says whether a request first sent to from may take its
// credentials to the URL to, where it was redirected. A client without
// credentials has none to keep back.
func (c *Client) credentialsFollow(from, to *url.URL) bool {
	return c.Username == "" && c.Password == "" && c.BearerToken == "" || origin(from) == origin(to) ||
		c.AllowRedirect != nil && c.AllowRedirect(&Ref{Scheme: to.Scheme, Host: to.Host})
}

// origin returns the scheme, host and port of u in one form.
func origin(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

// roundTrip sends req and follows its redirects, without the credentials where
// credentialsFollow refuses them: net/http alone keeps them for the same host
// name and its subdomains, whatever the scheme and port. It never adds them: to
// any other host name they do not go, even if credentialsFollow accepts it.
//
// The Request of the response is always set, which net/http leaves to the
// Transport: doOnce reads there which server answered.
func (c *Client) roundTrip(req *http.Request) (*http.Response, error) {
	hc := *c.HTTP
	last := req
	hc.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		last = r
		// Without the header, as after a redirect to a download host, there is
		// nothing to ask AllowRedirect, which may log its refusal.
		if r.Header.Get("Authorization") != "" && !c.credentialsFollow(via[0].URL, r.URL) {
			r.Header.Del("Authorization")
		}
		if c.HTTP.CheckRedirect != nil {
			return c.HTTP.CheckRedirect(r, via)
		}
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		return nil
	}
	resp, err := httpc.Do(&hc, req)
	if resp != nil && resp.Request == nil {
		resp.Request = last
	}
	return resp, err
}

// maxRedirects is the limit net/http applies when CheckRedirect is not set.
const maxRedirects = 10

// NewClient builds a client with sensible defaults. Auth is read from env
// REGISTRY_USERNAME / REGISTRY_PASSWORD if not set explicitly.
//
// HTTP/2 behaviour:
//   - https:// targets negotiate HTTP/2 via ALPN automatically (Go's
//     default Transport already does this when h2 is offered by the
//     peer). No code change required for HTTPS registries.
//   - http:// (plaintext) targets default to HTTP/1.1. Set the env
//     var REGISTRY_HTTP2_CLEARTEXT=1 to opt into HTTP/2 over plaintext
//     (h2c, RFC 7540 §3.4). This is what local cloud-boot test
//     registries on 127.0.0.1:5000 typically run on; Docker
//     Distribution v3.0+ accepts h2c connections.
//
// The h2c transport keeps a tiny manual dialer that just dials TCP
// and returns the conn unwrapped — http2 then runs its own framing
// directly on the TCP stream (no TLS, no upgrade dance).
func NewClient() *Client {
	httpClient := httpc.New(60 * time.Second)
	if os.Getenv("REGISTRY_HTTP2_CLEARTEXT") == "1" {
		httpClient.Transport = &http2.Transport{
			AllowHTTP: true,
			// http2 normally only speaks to https endpoints; this
			// dialer lets it use the plaintext TCP socket directly
			// for http:// URLs.
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		}
	}
	return &Client{
		HTTP:       httpClient,
		Username:   os.Getenv("REGISTRY_USERNAME"),
		Password:   os.Getenv("REGISTRY_PASSWORD"),
		tokens:     newTokenCache(),
		anonTokens: newTokenCache(),
	}
}

var manifestAccept = strings.Join([]string{
	ocispec.MediaTypeImageManifest,
	ocispec.MediaTypeImageIndex,
	"application/vnd.docker.distribution.manifest.v2+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
}, ", ")

// PullManifest fetches and decodes the image manifest at ref. It will NOT
// dereference an index; use PullManifestForPlatform for multi-arch repos.
func (c *Client) PullManifest(ref *Ref) (*ocispec.Manifest, []byte, error) {
	raw, _, err := c.fetchManifestRaw(ref)
	if err != nil {
		return nil, nil, err
	}
	var m ocispec.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, nil, fmt.Errorf("decode manifest: %w", err)
	}
	return &m, raw, nil
}

// PullManifestForPlatform fetches the manifest at ref; if it is an index it
// picks the manifest matching (osName, arch) and refetches it.
func (c *Client) PullManifestForPlatform(ref *Ref, osName, arch string) (*ocispec.Manifest, []byte, error) {
	raw, mediaType, err := c.fetchManifestRaw(ref)
	if err != nil {
		return nil, nil, err
	}
	if isIndex(raw, mediaType) {
		var idx ocispec.Index
		if err := json.Unmarshal(raw, &idx); err != nil {
			return nil, nil, fmt.Errorf("decode index: %w", err)
		}
		var chosen *ocispec.Descriptor
		for i := range idx.Manifests {
			d := &idx.Manifests[i]
			if d.Platform == nil {
				continue
			}
			if d.Platform.OS == osName && d.Platform.Architecture == arch {
				chosen = d
				break
			}
		}
		if chosen == nil {
			return nil, nil, fmt.Errorf("no manifest in index for %s/%s", osName, arch)
		}
		// A digest without ":" would be fetched as a tag, unverified.
		if err := chosen.Digest.Validate(); err != nil {
			return nil, nil, fmt.Errorf("index entry digest %q: %w", chosen.Digest, err)
		}
		sub := *ref
		sub.Reference = chosen.Digest.String()
		return c.PullManifest(&sub)
	}
	var m ocispec.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, nil, fmt.Errorf("decode manifest: %w", err)
	}
	return &m, raw, nil
}

// DescribeManifest returns a descriptor (mediaType, digest, size) for the
// manifest at ref — used to assemble an index from already-pushed manifests.
func (c *Client) DescribeManifest(ref *Ref) (ocispec.Descriptor, error) {
	raw, mediaType, err := c.fetchManifestRaw(ref)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	if mediaType == "" {
		// best effort: peek inside
		var probe struct {
			MediaType string `json:"mediaType"`
		}
		_ = json.Unmarshal(raw, &probe)
		mediaType = probe.MediaType
		if mediaType == "" {
			mediaType = ocispec.MediaTypeImageManifest
		}
	}
	return ocispec.Descriptor{
		MediaType: mediaType,
		Digest:    digest.FromBytes(raw),
		Size:      int64(len(raw)),
	}, nil
}

// fetchManifestRaw returns the bytes served for ref. When ref names a digest
// (a tag cannot contain ":") the bytes are checked against it, so a registry
// cannot answer a pinned reference with another manifest.
func (c *Client) fetchManifestRaw(ref *Ref) (raw []byte, contentType string, err error) {
	var want digest.Digest
	if strings.Contains(ref.Reference, ":") {
		want = digest.Digest(ref.Reference)
		if err := want.Validate(); err != nil {
			return nil, "", fmt.Errorf("manifest digest %q: %w", ref.Reference, err)
		}
	}
	u := ref.base() + "/manifests/" + ref.Reference
	resp, err := c.send(ref, "GET", u, http.Header{"Accept": {manifestAccept}}, nil)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, "", errStatus(resp)
	}
	contentType = resp.Header.Get("Content-Type")
	raw, err = readLimited(resp.Body, maxManifestBytes)
	if err != nil {
		return nil, "", fmt.Errorf("read manifest: %w", err)
	}
	if want != "" {
		if got := want.Algorithm().FromBytes(raw); got != want {
			return nil, "", fmt.Errorf("manifest digest mismatch: got %s want %s", got, want)
		}
	}
	return raw, contentType, nil
}

func isIndex(raw []byte, contentType string) bool {
	switch contentType {
	case ocispec.MediaTypeImageIndex,
		"application/vnd.docker.distribution.manifest.list.v2+json":
		return true
	}
	var probe struct {
		MediaType string               `json:"mediaType"`
		Manifests []ocispec.Descriptor `json:"manifests"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return false
	}
	if probe.MediaType == ocispec.MediaTypeImageIndex ||
		probe.MediaType == "application/vnd.docker.distribution.manifest.list.v2+json" {
		return true
	}
	return len(probe.Manifests) > 0
}

// PullBlob streams a blob into w and verifies the digest.
func (c *Client) PullBlob(ref *Ref, d digest.Digest, w io.Writer) (int64, error) {
	u := ref.base() + "/blobs/" + d.String()
	resp, err := c.send(ref, "GET", u, nil, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, errStatus(resp)
	}
	h := sha256.New()
	tee := io.MultiWriter(w, h)
	n, err := io.Copy(tee, resp.Body)
	if err != nil {
		return n, err
	}
	got := "sha256:" + hex.EncodeToString(h.Sum(nil))
	if got != d.String() {
		return n, fmt.Errorf("digest mismatch: got %s want %s", got, d)
	}
	return n, nil
}

// PullDescriptor is PullBlob for a descriptor taken from a manifest: it also
// stops, with an error, as soon as the registry sends more than desc.Size
// bytes. The digest only convicts such a blob once all of it is written, and
// init writes to a tmpfs: by then the machine may be out of memory.
func (c *Client) PullDescriptor(ref *Ref, desc ocispec.Descriptor, w io.Writer) (int64, error) {
	if desc.Size < 0 {
		return 0, fmt.Errorf("blob %s: negative size %d", desc.Digest, desc.Size)
	}
	return c.PullBlob(ref, desc.Digest, &limitWriter{w: w, left: desc.Size})
}

// PullSmallBlob returns a blob meant to be held in memory (a plan, a
// signature payload). One announced above MaxSmallBlobBytes is refused
// before it is requested.
func (c *Client) PullSmallBlob(ref *Ref, desc ocispec.Descriptor) ([]byte, error) {
	if desc.Size > MaxSmallBlobBytes {
		return nil, fmt.Errorf("blob %s: %d bytes, over the limit of %d", desc.Digest, desc.Size, MaxSmallBlobBytes)
	}
	var buf bytes.Buffer
	if _, err := c.PullDescriptor(ref, desc, &buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// limitWriter passes at most left bytes on to w and fails on the write that
// would exceed them.
type limitWriter struct {
	w    io.Writer
	left int64
}

func (l *limitWriter) Write(b []byte) (int, error) {
	if int64(len(b)) > l.left {
		return 0, errors.New("the registry sent more than the size in the manifest")
	}
	n, err := l.w.Write(b)
	l.left -= int64(n)
	return n, err
}

// readLimited reads r to the end, and fails if that is more than limit bytes.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("answer over the limit of %d bytes", limit)
	}
	return b, nil
}

// PushBlob uploads a blob via POST(start) + PUT(complete) (monolithic upload).
func (c *Client) PushBlob(ref *Ref, data []byte) (digest.Digest, error) {
	d := digest.FromBytes(data)
	if exists, err := c.headBlob(ref, d); err == nil && exists {
		return d, nil
	}
	// 1) initiate
	resp, err := c.send(ref, "POST", ref.base()+"/blobs/uploads/", nil, nil)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if resp.StatusCode != 202 {
		return "", errStatus(resp)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", errors.New("upload location header missing")
	}
	// 2) complete with PUT ?digest=...
	put, err := url.Parse(loc)
	if err != nil {
		return "", err
	}
	if !put.IsAbs() {
		put = &url.URL{Scheme: ref.Scheme, Host: ref.Host, Path: put.Path, RawQuery: put.RawQuery}
	}
	// The PUT goes to ref.Host whatever the host in Location. A registry behind
	// a TLS proxy may write http there: the credentials must not go in clear.
	if ref.Scheme == "https" {
		put.Scheme = "https"
	}
	q := put.Query()
	q.Set("digest", d.String())
	put.RawQuery = q.Encode()
	resp, err = c.send(ref, "PUT", put.String(),
		http.Header{"Content-Type": {"application/octet-stream"}}, bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if resp.StatusCode != 201 {
		return "", errStatus(resp)
	}
	return d, nil
}

func (c *Client) headBlob(ref *Ref, d digest.Digest) (bool, error) {
	resp, err := c.send(ref, "HEAD", ref.base()+"/blobs/"+d.String(), nil, nil)
	if err != nil {
		return false, err
	}
	resp.Body.Close()
	return resp.StatusCode == 200, nil
}

// PushManifest PUTs the manifest at the given reference.
func (c *Client) PushManifest(ref *Ref, m *ocispec.Manifest) (digest.Digest, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	return c.putManifest(ref, raw, ocispec.MediaTypeImageManifest)
}

// PushIndex PUTs an image index (manifest list) at ref.
func (c *Client) PushIndex(ref *Ref, idx *ocispec.Index) (digest.Digest, error) {
	raw, err := json.Marshal(idx)
	if err != nil {
		return "", err
	}
	return c.putManifest(ref, raw, ocispec.MediaTypeImageIndex)
}

func (c *Client) putManifest(ref *Ref, raw []byte, mediaType string) (digest.Digest, error) {
	resp, err := c.send(ref, "PUT", ref.base()+"/manifests/"+ref.Reference,
		http.Header{"Content-Type": {mediaType}}, bytes.NewReader(raw))
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	if resp.StatusCode != 201 {
		return "", errStatus(resp)
	}
	return digest.FromBytes(raw), nil
}

// send builds a request and hands it to do. Every registry request goes
// through here, so a reference that does not form a valid URL (a stray
// "%zz", a control character) is one error to the caller: the request is
// nil then, and using it would panic, which in PID 1 is a kernel panic.
//
// http.NewRequest sets ContentLength and GetBody from a *bytes.Reader.
//
// Neither error below may quote the reference: its host part can hold a
// password. Such a reference never worked (the credentials are dialled as
// part of the host name), so it is refused before any other error, a failed
// DNS lookup for one, gets to print it.
func (c *Client) send(ref *Ref, method, u string, header http.Header, body io.Reader) (*http.Response, error) {
	if strings.Contains(ref.Host, "@") {
		return nil, errors.New("the reference has credentials before its host: give them as rd.cloudboot.user and rd.cloudboot.pass at boot, or REGISTRY_USERNAME and REGISTRY_PASSWORD")
	}
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		// An EscapeError holds three characters, other causes more.
		var esc url.EscapeError
		if errors.As(err, &esc) {
			return nil, fmt.Errorf("the reference forms no valid URL: %w", esc)
		}
		return nil, errors.New("the reference forms no valid URL")
	}
	for k, v := range header {
		req.Header[k] = v
	}
	return c.do(ref, req)
}

// do issues req against the resolved endpoints of ref.Host in RFC 2782
// order. Non-SRV hosts produce a single-element endpoint list and behave
// identically to the original single-shot client. Retriable failures
// (connection errors and 5xx/408/429 responses) make the next endpoint be
// tried; 4xx errors are returned immediately because retrying won't change
// the outcome.
//
// The Bearer-token cache is keyed by the *original* ref.Host (i.e. the SRV
// name), so authentication is shared across the replicas of one logical
// registry.
// resolveEndpoints is a package-level indirection over ResolveEndpoints so
// tests can inject a deterministic endpoint list without going to DNS.
var resolveEndpoints = ResolveEndpoints

func (c *Client) do(ref *Ref, req *http.Request) (*http.Response, error) {
	eps, err := resolveEndpoints(ref.Host)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", ref.Host, err)
	}
	c = c.clientFor(ref)
	var last error
	for i, ep := range eps {
		if err := rewriteHost(req, ep.Host); err != nil {
			return nil, err
		}
		resp, err := c.doOnce(ref, req)
		if err == nil {
			if !shouldRetryStatus(resp.StatusCode) || i+1 == len(eps) {
				return resp, nil
			}
			last = fmt.Errorf("status %d from %s", resp.StatusCode, ep.Host)
			resp.Body.Close()
			continue
		}
		last = fmt.Errorf("%s: %w", ep.Host, err)
		if !isRetriableNetErr(err) || i+1 == len(eps) {
			return nil, last
		}
	}
	return nil, last
}

// doOnce sends req once against the host already written into req.URL,
// handling a single 401 challenge by negotiating a Bearer token.
func (c *Client) doOnce(ref *Ref, req *http.Request) (*http.Response, error) {
	c.applyAuth(ref, req)
	resp, err := c.roundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 401 {
		return resp, nil
	}
	chal := resp.Header.Get("Www-Authenticate")
	resp.Body.Close()
	// The server that answered chose the token server in chal, which gets the
	// username and password.
	if u := resp.Request.URL; !c.credentialsFollow(req.URL, u) {
		return nil, fmt.Errorf("redirected to %s://%s, which asks for a login: the credentials are not sent there", u.Scheme, u.Host)
	}
	// An answer that came through http proves nothing about who chose chal, even
	// if the last redirect led back to https.
	if u := insecureHop(resp.Request); req.URL.Scheme == "https" && u != nil {
		return nil, fmt.Errorf("asked for a login after a redirect through %s://%s: the credentials are not sent", u.Scheme, u.Host)
	}
	if chal == "" {
		return nil, errors.New("401 with no Www-Authenticate")
	}
	tok, err := c.fetchBearer(chal, req.URL.Scheme)
	if err != nil {
		return nil, err
	}
	c.tokens.set(ref.Host, tok)
	r2 := req.Clone(req.Context())
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		r2.Body = body
	}
	c.applyAuth(ref, r2)
	return c.roundTrip(r2)
}

// insecureHop returns the URL of the last request not sent over https among r
// and those whose redirects led to it, or nil. Request.Response is the redirect
// that caused a request; a Transport may leave its Request nil.
func insecureHop(r *http.Request) *url.URL {
	for r != nil && r.URL.Scheme == "https" && r.Response != nil {
		r = r.Response.Request
	}
	if r != nil && r.URL.Scheme != "https" {
		return r.URL
	}
	return nil
}

// rewriteHost swaps req.URL.Host (and req.Host) to the given endpoint and
// rewinds the request body if it was constructed with GetBody.
func rewriteHost(req *http.Request, host string) error {
	req.URL.Host = host
	req.Host = host
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return fmt.Errorf("rewind body: %w", err)
		}
		req.Body = body
	}
	return nil
}

func shouldRetryStatus(s int) bool {
	return s >= 500 || s == 408 || s == 429
}

func isRetriableNetErr(err error) bool {
	// Conservatively treat any transport-level error as retriable. The auth
	// challenge layer in doOnce never wraps a plain network error in another
	// type, so this is exhaustive in practice.
	return err != nil
}

func (c *Client) applyAuth(ref *Ref, req *http.Request) {
	// Operator-supplied bearer (e.g. from Keystone AC exchange)
	// wins over both the cached negotiated token and basic auth —
	// it's the authoritative credential for this VM session.
	if c.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.BearerToken)
		return
	}
	if t, ok := c.tokens.get(ref.Host); ok {
		req.Header.Set("Authorization", "Bearer "+t)
		return
	}
	if c.Username != "" || c.Password != "" {
		req.SetBasicAuth(c.Username, c.Password)
	}
}

// fetchBearer parses Bearer realm=...,service=...,scope=... and obtains a
// token. scheme is the one the registry was asked over: one reached over HTTPS
// cannot have the username and password sent to its realm in clear.
func (c *Client) fetchBearer(chal, scheme string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(chal), "bearer ") {
		return "", fmt.Errorf("unsupported challenge: %s", chal)
	}
	params := map[string]string{}
	for _, p := range splitChallenge(chal[len("Bearer "):]) {
		kv := strings.SplitN(p, "=", 2)
		if len(kv) != 2 {
			continue
		}
		params[strings.TrimSpace(kv[0])] = strings.Trim(kv[1], `" `)
	}
	realm := params["realm"]
	if realm == "" {
		return "", errors.New("bearer challenge missing realm")
	}
	u, err := url.Parse(realm)
	if err != nil {
		return "", err
	}
	q := u.Query()
	if s, ok := params["service"]; ok {
		q.Set("service", s)
	}
	if s, ok := params["scope"]; ok {
		q.Set("scope", s)
	}
	u.RawQuery = q.Encode()
	// Built from the URL already parsed above: rendering it and parsing it
	// again would only add an error that cannot be told from the first. What
	// http.NewRequest would also do is drop the colon of an empty port, which
	// otherwise ends up in the Host header.
	u.Host = strings.TrimSuffix(u.Host, ":")
	req := &http.Request{Method: "GET", URL: u, Header: http.Header{}}
	if c.Username != "" || c.Password != "" {
		if scheme == "https" && u.Scheme != "https" {
			return "", fmt.Errorf("the registry is reached over https, but its token realm %s://%s is not: the credentials are not sent there", u.Scheme, u.Host)
		}
		req.SetBasicAuth(c.Username, c.Password)
	}
	resp, err := c.roundTrip(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", errStatus(resp)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	b, err := readLimited(resp.Body, maxTokenBytes)
	if err != nil {
		return "", fmt.Errorf("read token: %w", err)
	}
	if err := json.NewDecoder(bytes.NewReader(b)).Decode(&tok); err != nil {
		return "", err
	}
	if tok.Token != "" {
		return tok.Token, nil
	}
	return tok.AccessToken, nil
}

func splitChallenge(s string) []string {
	out := []string{}
	var cur strings.Builder
	inQuote := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch == '"':
			inQuote = !inQuote
			cur.WriteByte(ch)
		case ch == ',' && !inQuote:
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		default:
			cur.WriteByte(ch)
		}
	}
	if cur.Len() > 0 {
		out = append(out, strings.TrimSpace(cur.String()))
	}
	return out
}

// errStatus reports an answer whose status is not the one expected: the code,
// then what the server says about it, if anything.
func errStatus(r *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4<<10))
	// The URL is the one that answered, after any redirect. Its query is left
	// out: that of a blob store is a signature, good for downloading the blob.
	u := url.URL{Scheme: r.Request.URL.Scheme, Host: r.Request.URL.Host, Path: r.Request.URL.Path}
	// The code and not r.Status, whose text is the server's to choose.
	status := strings.TrimSpace(fmt.Sprintf("%d %s", r.StatusCode, http.StatusText(r.StatusCode)))
	msg := strings.TrimSpace(string(body))
	if msg == "" {
		return fmt.Errorf("%s %s: %s", r.Request.Method, u.String(), status)
	}
	return fmt.Errorf("%s %s: %s: %s", r.Request.Method, u.String(), status, msg)
}
