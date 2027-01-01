<p align="center"><img src="https://raw.githubusercontent.com/cloud-boot/brand/main/social/cloud-boot.png" alt="cloud-boot/init" width="720"></p>

# cloud-boot/init

PID-1 Go binary embedded in the cloud-boot bootstrap initramfs. Once
the firmware starts the UKI (built by [`../uki`](https://github.com/cloud-boot/uki)) this
binary runs as `/init` and, depending on the cmdline, either:

- fetches an HCL boot plan from an OCI registry and chain-boots a
  remote kernel + initrd via `kexec` (network / OCI mode), or
- mounts a local virtio-blk disk and `kexec`s into the distro's own
  `/boot/vmlinuz-*` + initrd (disk mode).

The host-side toolchain that assembles the UKI itself (cross-compile
init, build cpio.gz, build PE/UKI, build FAT ESP, build ISO) lives in
the sibling [`cloud-boot/uki`](https://github.com/cloud-boot/uki) repo. Shared infrastructure
(cpio writer, OCI v2 client) is exported here under `pkg/`.

```
┌─ boot.iso (xorriso, El Torito UEFI) ─────────────────────────────────────┐
│  /efiboot.img  (FAT16 ESP)                                               │
│     └─ /EFI/BOOT/BOOT{X64,AA64,RISCV64}.EFI   <- Unified Kernel Image    │
│                                                                          │
│   UKI = systemd UEFI stub (per arch)                                     │
│       + .linux    = vmlinuz (host)                                       │
│       + .initrd   = cpio.gz {/init = cloud-boot-init}                         │
│       + .cmdline  = "... cloudboot.plan=registry/repo:tag ..."               │
└─────────────────────────────┬────────────────────────────────────────────┘
                              │ firmware loads UKI
                              ▼
                   cloud-boot-init (PID 1, statically linked Go)
                              │ mount /proc /sys /dev /run
                              │ DHCPv4 on virtio-net (klibc ip= also OK)
                              │ HTTPS GET plan manifest (multi-arch idx OK)
                              │   └ plan layer (HCL) → pick target by GOARCH
                              │ HTTPS GET kernel / initrd / modules refs
                              │   └ each may be a multi-arch image index
                              │ concat initrd ++ modules.cpio.gz
                              │ kexec_file_load(kernel, final-initrd, cmd)
                              ▼
                     reboot(LINUX_REBOOT_CMD_KEXEC)
```

## Layout

| Path                 | Role |
| -------------------- | ---- |
| `cmd/cloud-boot-init` | PID 1 in the initramfs (Linux; cross-built for the target arch) |
| `pkg/cpio`           | newc cpio writer (exported — also consumed by [../uki](https://github.com/cloud-boot/uki)) |
| `pkg/oci`            | OCI Distribution v2 client (exported — pull at boot, push from host) |
| `internal/kexec`     | `kexec_file_load(2)` + `reboot(KEXEC)` wrapper |
| `internal/netconf`   | netlink link-up + DHCPv4 |
| `internal/cosign`    | Cosign signature verifier (PKIX key, simple-signing) |
| `internal/lldp`      | LLDP RX/TX over AF_PACKET (neighbor discovery + advert.) |
| `internal/plan`      | HCL plan parser + target selection (with EvalContext) |
| `examples/plan.hcl`  | Sample boot plan |

The host-side UKI assembly logic and the OCI push CLI moved to
[`../uki`](https://github.com/cloud-boot/uki) — `cloud-boot-build` and `cloud-boot-push`. The
pure-Go PE/COFF section appender stays in its own module
[`github.com/go-coff/pe`](https://github.com/go-coff/pe); during local
development a `replace` directive in [go.mod](go.mod) points at the
sibling checkout (`../../go-coff/pe`).

## Boot plan (HCL)

```hcl
default_target = "primary"

target "primary" {
    # `index` is the primary OCI ref — typically a multi-arch image
    # index whose per-arch manifest bundles kernel + initrd + modules
    # + cmdline as separate layers. cloud-boot-init merges all
    # recognised layers from this manifest into a single boot.
    index   = "registry.example.com/boot/linux:6.6"
    cmdline = "console=ttyS0 ro root=/dev/vda1"
}

target "rescue" {
    arch    = "amd64"   # optional arch filter
    # Role-specific refs (kernel / initrd / modules) override the
    # matching layer carried by `index`. Use them to swap one piece
    # without rebuilding the full bundle.
    kernel  = "registry.example.com/boot/rescue:latest"
    cmdline = "console=ttyS0 single"
}
```

The plan itself is pushed as an OCI artifact whose single layer carries
`application/vnd.cloudboot.plan.v1+hcl`.

### Target attribute reference

| Attribute | HCL type | Notes |
| --------- | -------- | ----- |
| `arch`    | string | Optional filter (`amd64` / `arm64` / `riscv64`). Plan.Pick skips non-matching targets. |
| `version` | string | Free-form release tag. Exposed inside the target as `self.version`. |
| `label`   | string | Shown in the interactive menu. |
| `index`   | string | Primary OCI ref (often a multi-arch index). |
| `kernel` / `initrd` / `modules` | string | Role-specific OCI refs. Override the matching layer from `index`. |
| `cmdline` | string **or** list of strings | List elements are joined with a single space — useful for multi-token cmdlines (see below). |
| `disk { … }` | block | Mutually exclusive with the OCI refs above. See *Disk mode*. |

### Cmdline as list

When a cmdline has many tokens, the list form keeps each on its own
line. Decode joins them with a single space:

```hcl
target "alpine" {
  version = "3.21"
  index   = "registry/alpine:${self.version}"
  cmdline = [
    "console=ttyS0",
    "ip={{.IPSpec}}",
    "alpine_repo=https://dl-cdn.alpinelinux.org/alpine/v${self.version}/main",
  ]
}
```

### `locals` and `self`

A top-level `locals { … }` block defines reusable values, evaluated
once against the plan's EvalContext (so they can themselves reference
`arch`, `lldp.*`, etc.). Inside a target, `self` exposes that target's
scalar fields (`self.name`, `self.arch`, `self.version`), so URLs and
labels can be composed without DRY violations:

```hcl
locals {
  registry    = "_oci._tcp.registry.example.com/boot"
  alpine_repo = "https://dl-cdn.alpinelinux.org/alpine"
  console     = arch == "arm64" ? "ttyAMA0" : "ttyS0"   # locals see `arch`
}

target "alpine" {
  version = "3.21"
  label   = "Alpine ${self.version}"
  index   = "${local.registry}/alpine:${self.version}"
  cmdline = [
    "console=${local.console}",
    "ip={{.IPSpec}}",
    "alpine_repo=${local.alpine_repo}/v${self.version}/main",
  ]
}
```

`self` only carries the scalars decoded *before* the per-target
expression pass — i.e. `name`, `arch`, `version`. Cross-referencing
the other resolved fields (e.g. `self.index`) is intentionally not
supported, since it would be circular.

### Cmdline templating (`{{.…}}`)

After HCL decoding, each target's cmdline goes through a Go
`text/template` pass against runtime facts cloud-boot has learned:

| Variable | Meaning |
| -------- | ------- |
| `{{.IP}}` / `{{.Netmask}}` / `{{.CIDR}}` / `{{.Gateway}}` / `{{.Iface}}` | DHCP-resolved (or static-`ip=`-supplied) network facts. |
| `{{.DNS}}` / `{{.DNSAll}}` | First / all DNS servers from the lease. |
| `{{.IPSpec}}` | Pre-built klibc `ip=` value: `client::gw:mask::iface:off[:dns0[:dns1]]`. Drop into `ip={{.IPSpec}}` so the next kernel reuses the lease instead of redoing DHCP. |
| `{{.Registry}}` | host:port of the OCI registry the target resolves to (SRV-resolved when applicable). |
| `{{.RegistryScheme}}` / `{{.RegistryBase}}` | Convenience: `http`/`https` and `<scheme>://<host>/v2`. |
| `{{.ModloopURL}}` | Full SRV-resolved OCI blob URL of the modloop layer when present. |

Templates that reference an unknown key render as the zero value
(`""`), so plans without any `{{…}}` are unaffected.

### DNS override

```hcl
dns = ["10.0.2.2", "1.1.1.1"]   # optional, replaces DHCP DNS
```

`cloudboot.dns=ip,ip,…` on the kernel cmdline takes precedence over
this field.

## Media types

| Layer | mediaType |
| ----- | --------- |
| vmlinuz | `application/vnd.cloud-boot.kernel.v1` |
| initrd  | `application/vnd.cloud-boot.initrd.v1` |
| modules | `application/vnd.cloud-boot.modules.v1.cpio+gzip` |
| modloop | `application/vnd.cloud-boot.modloop.v1+squashfs` |
| apkovl  | `application/vnd.cloud-boot.apkovl.v1+tar.gz` |
| cmdline | `application/vnd.cloudboot.cmdline.v1` |
| plan    | `application/vnd.cloudboot.plan.v1+hcl` |
| config  | `application/vnd.cloud-boot.boot.config.v1+json` |

### Alpine layers: modloop vs apkovl

`modloop` (squashfs) and `apkovl` (system overlay tar.gz) are Alpine-
specific layers handled differently at boot:

- **modloop**: served by URL. cloud-boot-init resolves the OCI host
  (incl. SRV) and auto-injects `modloop=<url>` on the kernel cmdline.
  Alpine's init wgets it at boot. We don't download it ourselves —
  it's typically 16 MB+ and embedding would bloat the initrd we
  kexec into.
- **apkovl**: downloaded by cloud-boot-init and **embedded** in the
  kexec'd initramfs as `/apkovl.tar.gz` (via a cpio.gz concat).
  Auto-injected as `apkovl=/apkovl.tar.gz`. We embed because
  Alpine's `unpack_apkovl` keys its codec on the filename suffix
  (`${ovl##*.}`); an OCI digest URL tail (`sha256:…`) doesn't end
  in `.gz`, which would mis-route into the encrypted-overlay
  branch and crash before `/tmp/repositories` is created. Apkovls
  are KB-scale, so the bloat is negligible.

Plans can still override either by setting `modloop=…` / `apkovl=…`
explicitly in the cmdline — auto-injection only fires when the
directive is absent.

**Known cosmetic quirk** — when Alpine's `/init` reaches its
`remount_fstab_entry` pass (after the apkovl has been unpacked), it
iterates over `$ovl` + `/tmp/repositories` and runs `df -P "$dir"`
to find the device backing each entry. For `$ovl = /apkovl.tar.gz`
the file lives on the initramfs rootfs, which doesn't appear in
`/proc/mounts` — so busybox-df writes `df: /apkovl.tar.gz: can't
find mount point` to stderr and produces the column header on
stdout, which then trips `stat: can't stat 'Filesystem'`. Both
messages are harmless: the function's own logic skips the entry
when no mount info comes back, and the boot completes. Suppressing
the warnings would require patching Alpine's `/init`, which is out
of scope for cloud-boot.

## Kernel command line

| Key | Meaning |
| --- | --- |
| `cloudboot.plan=<ref>`      | OCI ref of the HCL plan (preferred) |
| `cloudboot.image=<ref>`     | OCI ref of a single all-in-one image (legacy) |
| `cloudboot.target=<name>`   | Plan target selector |
| `cloudboot.cmdline=<text>`  | Override the cmdline for the chained kernel (OCI or disk mode) |
| `cloudboot.insecure=1`      | Use plain HTTP for the plan, the target's artifacts and the `{{.RegistryBase}}` URL given to the next kernel. Without it, HTTPS is used unless the reference starts with `http://` or its host is exactly `localhost` or `127.0.0.1` (any port). |
| `cloudboot.lldp=0`          | Disable LLDP listen + transmit |
| `cloudboot.lldp.wait=<dur>` | LLDP receive timeout (default `10s`) |
| `cloudboot.lldp.tx=0`       | Disable LLDP transmit only |
| `cloudboot.lldp.name=<text>`| LLDP system-name advertised by this host |
| `cloudboot.cosign=enforce\|warn\|off` | Cosign policy when `/etc/cosign.pub` is present (default `enforce`). `warn` logs failures and continues; `off` skips verification entirely. |
| `cloudboot.metadata.cosign=allow\|ignore` | Whether the JSON document at `cloudboot.metadata.url` may set `cloudboot.cosign` (default `ignore`, also for any other value). Read from the command line only, never from the document. See [What metadata may change](#what-metadata-may-change). |
| `cloudboot.metadata.image=allow\|ignore` | On an image that holds a Cosign key, whether the metadata document may set `cloudboot.image` or an empty `cloudboot.plan`. Same default, and read from the command line only. |
| `cloudboot.metadata.cmdline=allow\|ignore` | On an image that holds a Cosign key, whether the metadata document may set `cloudboot.cmdline`. Same default, and read from the command line only. |
| `cloudboot.metadata.insecure=allow\|ignore` | On an image that holds a Cosign key, whether the metadata document may set `cloudboot.insecure`. Same default, and read from the command line only. |
| `cloudboot.dns=ip,ip,…`     | Override DHCP-supplied DNS resolvers before the plan-fetch SRV lookup. Takes precedence over the plan's `dns = […]` field. Useful when the plan registry sits behind a private resolver. |
| `ip=<klibc spec>`           | Static IPv4 instead of DHCP |
| `rd.cloudboot.user=...`     | Registry basic-auth username |
| `rd.cloudboot.pass=...`     | Registry basic-auth password |
| `rd.cloudboot.hosts=<host[:port]>,…` | The servers that may receive the registry credentials, besides those of `cloudboot.plan` and `cloudboot.image` on the command line. `*` means every server. Without a Cosign key in the image, this only matters for the servers a registry redirects to. See [Which registries receive the credentials](#which-registries-receive-the-credentials). |
| `cloudboot.disk=<device>`   | **Disk mode**: mount this device, kexec into its `/boot` kernel |
| `cloudboot.disk.fs=<type>`  | Filesystem type for `cloudboot.disk` (default `ext4`) |
| `cloudboot.disk.kernel=<path>` | Pin a specific kernel under the mount (default: newest `/boot/vmlinuz-*`) |
| `cloudboot.disk.initrd=<path>` | Pin a specific initrd (default: paired with the kernel) |

## Disk mode

In addition to the OCI / plan-based path, `cloud-boot-init` can also
boot a **local distro** that's already installed on a virtio-blk
disk. This is the typical pattern when the bootstrap UKI lives in
the ESP and the rest of the system is on `/dev/vda2`:

```sh
cloudboot.disk=/dev/vda2
```

flips the init into a stripped-down code path:

1. Mount `/dev/vda2` (ext4 by default) on `/mnt` read-only.
2. Find a kernel: explicit `cloudboot.disk.kernel=…`, or the newest
   `/mnt/boot/vmlinuz-*`.
3. Pair an initrd by version suffix: `initrd.img-X` (Debian / Ubuntu),
   `initramfs-X.img` (Fedora / RHEL), or `initrd-X` (Arch / openSUSE).
4. Build the next kernel's cmdline from `cloudboot.cmdline=…` or
   `/mnt/etc/kernel/cmdline` if present.
5. `kexec_file_load` + `reboot(LINUX_REBOOT_CMD_KEXEC)`.

No network is brought up, no LLDP, no OCI client, no cosign. This is
the right mode for "ephemeral cloud guest where the rootfs already
holds the distro kernel I want to run". Pair with the
[`Dockerfile.{arm64,amd64}-disk`](https://github.com/cloud-boot/kernel)
bootstrap kernels (tiny + virtio + ext4 + kexec, ~2.5 MiB).

## LLDP-aware plans

After bringing the link up, `cloud-boot-init` opens an `AF_PACKET` socket and waits
up to `cloudboot.lldp.wait` for one LLDP frame from the upstream switch. The
decoded TLVs are exposed to the HCL plan as a `lldp` object:

| Variable             | Meaning |
| -------------------- | ------- |
| `lldp.available`     | `true` if any LLDP TLV was decoded |
| `lldp.chassis_id`    | Switch chassis MAC (or other subtype value) |
| `lldp.port_id`       | Upstream port ID (typically the iface name) |
| `lldp.system_name`   | `sysName` advertised by the switch |
| `lldp.system_desc`   | `sysDescr` advertised by the switch |
| `lldp.port_desc`     | Port description (e.g. VLAN label) |
| `lldp.mgmt_addr`     | First management address (v4 or v6) |

In parallel the init transmits one LLDP frame announcing the host (chassis ID
= NIC MAC, port ID = iface, system name = `cloud-boot-<arch>` or
`cloudboot.lldp.name=`), so the switch's LLDP neighbor table sees the booting
machine. Both directions can be disabled selectively from the cmdline.

Plan fields are HCL expressions, so:

```hcl
target "primary" {
  kernel  = "registry.example.com/boot/linux:6.6"
  cmdline = lldp.available
    ? "console=ttyS0 hostname=node-${lldp.port_id}"
    : "console=ttyS0"
}
```

## Boot facts for the next kernel

Before kexec (or the reboot sink), `cloud-boot-init` appends one JSON
document to the target's initrd, at `/cloud-boot/boot-facts.json` (mode
0600). It records what init learnt: the DHCP lease, the LLDP neighbour, the
chosen target with the plan it came from, and the metadata URL.

- **When it is absent**: disk targets, disk mode, and targets without an
  initrd get no document. A failure to write it is logged and the boot goes on
  without it, so a reader must tolerate its absence.
- **Credentials**: the metadata URL and the plan reference lose their
  userinfo, query and fragment. Their *path* is kept, so do not put a secret
  in it (`https://host/<token>/user-data`): it would be readable by the
  booted system and, with `cloudboot.exit=reboot`, stored on the ESP.
- **LLDP strings are untrusted**: they come from an unauthenticated frame.

## High availability via DNS SRV

Any OCI reference whose host portion matches the RFC 2782 service-name shape
— `_<service>._tcp.<zone>` or `_<service>._udp.<zone>` — is resolved at
boot by querying DNS for SRV records. The replicas are tried in
priority-ascending / weight-randomised order, with automatic failover on
TCP connection errors, request timeouts, and HTTP 5xx / 408 / 429 responses.
A 30-second in-process cache avoids hammering the resolver on multi-blob
pulls.

```hcl
target "primary" {
  kernel  = "_oci._tcp.registry.example.com/boot/linux:6.6"
  initrd  = "_oci._tcp.registry.example.com/boot/initrd:fedora"
  modules = "_oci._tcp.registry.example.com/boot/modules:6.6"
}
```

Example BIND zone:

```dns
_oci._tcp.registry.example.com. 60 IN SRV 10 50 443 reg-a.example.com.
_oci._tcp.registry.example.com. 60 IN SRV 10 50 443 reg-b.example.com.
_oci._tcp.registry.example.com. 60 IN SRV 20  0 443 reg-dr.example.com.
```

The plan reference baked into the boot UKI (`cloudboot.plan=...`) may itself
use an SRV host: that single string becomes both the bootstrap registry
and the source of truth for every artifact reference inside the plan.
Bearer-token auth is cached per logical SRV name, so re-auth doesn't fire
on each replica swap.

## Multi-arch

- `cloud-boot-build -arch amd64|arm64|riscv64` cross-compiles the init for the
  target arch and selects the right systemd stub
  (`linuxx64.efi.stub`/`linuxaa64.efi.stub`/`linuxriscv64.efi.stub`) and the
  right EFI fallback name (`BOOTX64.EFI`/`BOOTAA64.EFI`/`BOOTRISCV64.EFI`).
- `cloud-boot-push artifact -platform linux/amd64 ...` pushes a single-arch
  manifest (the platform info goes both into the config blob and, later,
  into the index entry).
- `cloud-boot-push index -p linux/amd64=<ref-amd64> -p linux/arm64=<ref-arm64>
  <out-ref>` writes an OCI image index pinning each arch.
- At boot, `cloud-boot-init` walks each ref using `runtime.GOARCH`; if the ref
  points at an index, the matching child manifest is fetched.

## Build dependencies (host)

`go` 1.22+, `mformat`/`mmd`/`mcopy` (mtools), `xorriso`, a Linux `vmlinuz` for
the target arch (with `CONFIG_EFI_STUB`, `CONFIG_VIRTIO_NET`,
`CONFIG_VIRTIO_PCI`, `CONFIG_DEVTMPFS`, `CONFIG_KEXEC_FILE`), and the matching
systemd UEFI stub.

The PE section assembly is done in pure Go (via
[`github.com/go-coff/pe`](https://github.com/go-coff/pe)) so
**binutils/objcopy is not required**.

On macOS: `brew install mtools xorriso qemu` and fetch the kernel + stub from
any Linux distro image.

## Quickstart

All workflow commands go through [Taskfile.yaml](Taskfile.yaml) (install
[Task](https://taskfile.dev) → `brew install go-task`). Run `task -l` for a
full list.

```sh
# 1) Local OCI registry on :5000
task registry

# 2) Push per-arch kernel (and optional initrd/modules) artifacts
task push:artifact ARCH=amd64 \
        KERNEL=./payload/vmlinuz-amd64 \
        INITRD=./payload/initrd-amd64.img \
        MODULES=./payload/modules-amd64.cpio.gz \
        IMAGE=127.0.0.1:5000/boot/linux:6.6-amd64

task push:artifact ARCH=arm64 \
        KERNEL=./payload/vmlinuz-arm64 \
        INITRD=./payload/initrd-arm64.img \
        MODULES=./payload/modules-arm64.cpio.gz \
        IMAGE=127.0.0.1:5000/boot/linux:6.6-arm64

# 3) (optional) Combine the per-arch manifests into a multi-arch index
task push:index \
        PLATFORMS="linux/amd64=127.0.0.1:5000/boot/linux@sha256:...,linux/arm64=127.0.0.1:5000/boot/linux@sha256:..." \
        INDEX_REF=127.0.0.1:5000/boot/linux:6.6

# 4) Push the boot plan that references those refs
task push:plan PLAN=examples/plan.hcl PLAN_REF=127.0.0.1:5000/boot/plan:latest

# 5) Build an ISO for the host arch you intend to boot
task iso ARCH=amd64 \
         KERNEL=./host/vmlinuz-amd64 \
         STUB=/usr/lib/systemd/boot/efi/linuxx64.efi.stub \
         PLAN_REF=127.0.0.1:5000/boot/plan:latest \
         INSECURE=1

# 6) Boot
task qemu          # amd64 (x86_64) defaults
task qemu:arm64    # arm64 sensible defaults
```

### Packing modules from a host

```sh
./bin/cloud-boot-push modpack -src /lib/modules/6.6.0-amd64 -o modules-amd64.cpio.gz
```

(Equivalent to: `cd /lib/modules && find 6.6.0-amd64 | cpio -o -H newc | gzip`,
but rooted at `lib/modules/<release>/`.)

## How modules end up on the booted kernel

`kexec_file_load(2)` accepts a single initrd FD. The Linux early-init code
handles **concatenated cpio archives**, compressed or not, natively (each
terminated by its own `TRAILER!!!` entry). cloud-boot-init therefore appends
`modules.cpio.gz` to the downloaded initrd before kexec'ing, after 4 to 7 zero
bytes: they align the next archive, and end a legacy lz4 (`lz4 -l`) one.

## Security notes

- Prefer HTTPS in production (drop `-insecure`).
- Pulled blobs are SHA-256 verified against the manifest digests, and so is a
  manifest fetched by digest, including the one picked from an index. With a
  cosign key, a plan named by tag is resolved once: the signature is checked
  for that digest, and the plan is pulled by it.
- What one answer can make init hold in memory is bounded: 4 MiB for a
  manifest, a plan, a signature payload or a command-line layer, 1 MiB for a
  registry token. The other layers go to files on the tmpfs, which is memory
  too: at most one of each kind per artifact is downloaded, and it is cut off,
  with an error, once it exceeds the size its manifest announces. That size
  itself is not bounded.
- Credentials do not go in an image reference (`user:password@host/...` is
  refused): use `rd.cloudboot.user` and `rd.cloudboot.pass`. They are not sent
  to an `http` token server named by a registry reached over HTTPS. On an image
  that holds a Cosign key, only the registries its command line names receive
  them: see [below](#which-registries-receive-the-credentials).
- A redirect from HTTPS to `http` is refused when following it would repeat
  credentials: the metadata token, the OpenStack application credential, or the
  token a registry hands to a client without credentials, if the `http` server
  has the registry's host name or a subdomain of it. The credentials of a
  registry are not repeated to an `http` server it redirects to, so the redirect
  is followed, unless `rd.cloudboot.hosts` or the command line
  [allows that server](#redirects-to-another-server) and it has such a name: the
  redirect is then refused.
- If a request to an HTTPS registry is redirected through `http` and then asked
  for a login, the pull fails and init does not log in, even if a later redirect
  led back to HTTPS. The error can name the `http` step instead of the server that
  asks for the login. Once you know which server that is, and that it is the right
  one, name it in the reference instead of the registry that redirects.
- A redirect from HTTPS to `http` that repeats no credentials is followed, so
  metadata fetched without a token, or redirected to another host name, can end
  up read over `http`. Whoever can alter it there controls
  [what metadata may change](#what-metadata-may-change): use a metadata server
  that does not redirect to `http`.
- Each log message takes one line of the console, and what is not printable in
  it, such as a line feed or an escape character in a server's error, is written
  `\n` or `\x1b`.
- Trust comes from the CA bundle Go's `crypto/x509` finds at the standard
  paths; ship `/etc/ssl/certs/ca-certificates.crt` in the initramfs if you
  use a private CA.

### Cosign signatures

Generate a key pair with `cosign generate-key-pair` (or use an existing one).
Embed the public key into the ISO at build time:

```sh
task iso ARCH=amd64 \
         KERNEL=./host/vmlinuz \
         STUB=/usr/lib/systemd/boot/efi/linuxx64.efi.stub \
         PLAN_REF=127.0.0.1:5000/boot/plan:latest \
         COSIGN_KEY=./cosign.pub
```

(`cloud-boot-build -cosign-key cosign.pub` writes the key into the initramfs at
`/etc/cosign.pub`.) Then sign each plan/artifact pushed:

```sh
cosign sign --key cosign.key registry.example.com/boot/plan@sha256:...
```

At boot, `cloud-boot-init` reads `/etc/cosign.pub`, fetches the legacy
`<repo>:sha256-<digest>.sig` tag for the plan manifest, and verifies the
simple-signing envelope (ECDSA / RSA / Ed25519) against the SHA-256 of the
referenced digest. The chain of trust then runs *signed plan → manifest
digests → blob digests* — **so the plan must reference digests, not tags**,
for end-to-end integrity:

```hcl
target "primary" {
  kernel  = "registry/boot/linux@sha256:abc123..."
  initrd  = "registry/boot/initrd@sha256:def456..."
  modules = "registry/boot/modules@sha256:789abc..."
  cmdline = "console=ttyS0 ro"
}
```

When a key is present, and unless `cloudboot.cosign=off`, init logs a warning
for each artifact the chosen target names by tag, `cloudboot.image=` included:
no signature covers what the registry serves for it. It still boots it.

A signature says that the holder of the key signed this manifest. It does not
say which repository or tag the manifest belongs to, nor that it is the latest:
init does not compare the repository name written in the signature, and a
signature has no expiry. When `cloudboot.plan=`, or a `subplan` in a plan, names
a tag, whoever controls the registry can therefore serve any plan signed with
the same key, an older one or another repository's. The warning above does not
cover plans named by tag. To prevent or limit that:

- name the plan by digest, `cloudboot.plan=registry/boot/plan@sha256:...`, and
  every `subplan` it leads to. A metadata document can replace `cloudboot.plan`:
  the digest has to be in that document too if it names a plan;
- where a plan has to follow a tag, use one key per group of machines that may
  boot the same plans, so one boot image per group: init reads a single key. An
  older plan of that group is still accepted.

`cloudboot.cosign=warn` logs verification failures and continues; `cloudboot.cosign=off`
disables verification entirely. Keyless (Fulcio + Rekor) verification is not
yet supported — it would require online connectivity to Fulcio and Rekor at
boot, plus X.509 OID-based identity validation.

### What metadata may change

The document at `cloudboot.metadata.url`, JSON or HCL2, overrides the command
line, except for the keys below. Init ignores them and logs a warning, unless the
image's own command line allows them:

| Key in the document | Ignored | To allow it |
| --- | --- | --- |
| `cosign` | always | `cloudboot.metadata.cosign=allow` |
| `image`, or an empty `plan` | when the image holds a Cosign key | `cloudboot.metadata.image=allow` |
| `cmdline` | when the image holds a Cosign key | `cloudboot.metadata.cmdline=allow` |
| `insecure` | when the image holds a Cosign key | `cloudboot.metadata.insecure=allow` |
| an empty `dns` | when the image holds a Cosign key | no setting: leave `cloudboot.dns` off the command line to let the plan choose the resolvers |

"Holds a Cosign key" means that `/etc/cosign.pub` is in the image, whatever
`cloudboot.cosign` says. The reasons: no signature covers `cloudboot.image`, an
empty `plan` makes init fall back to the embedded plan or, if there is none, to
that image, `cmdline` replaces the whole command line that a signed plan gives
the next kernel, and `insecure=1` switches to plain HTTP the registry URLs that
this kernel may download its root filesystem from, which init does not check.

The document cannot set `metadata.cosign`, `metadata.image`, `metadata.cmdline` or
`metadata.insecure` itself. It can still choose the target and name another plan,
even one whose reference starts with `http://`: that covers the download of the
plan only, not of the artifacts it names. That plan goes
through the same `cloudboot.cosign` policy as any other: `enforce` refuses it
without a valid signature, `warn` only logs the failure, `off` checks nothing.
When `cosign` is allowed, init logs a warning if the value is `warn` or `off`. The
HCL2 form has no `cosign`, `image` or `insecure` key, and an empty value in it
changes nothing.

**Before upgrading**, if the image holds a key and your metadata sets `image`, an
empty `plan` or `cmdline`: earlier versions applied them. Init now boots with the
values of the image's command line and of the plan instead. The machine may boot
another system than before, boot with other kernel arguments, or stop if the
command line gives neither a plan nor an image and none is embedded. To keep the
old behaviour, add the setting from the table to the image.

**Before upgrading**, if the image holds a key and your metadata sets `insecure`:
earlier versions applied it. Init now uses the value of the image's command line.
Check both cases:

- Metadata says `1`, the command line does not: init now uses HTTPS, and fails if
  the registry only speaks HTTP. To keep the old behaviour, add
  `cloudboot.metadata.insecure=allow` to the image.
- Metadata says anything else, for example `0`, and the command line says `1`:
  init now **uses plain HTTP**. Remove `cloudboot.insecure` from the command line.

**Before upgrading**, if your metadata sets `cosign`: earlier versions always
applied it. After the upgrade, an image that holds a key uses the policy of its
own command line, `enforce` by default. Check both cases:

- Metadata says `warn` or `off`, the command line says `enforce` or nothing: init
  now refuses an unsigned plan. To keep the old behaviour, add
  `cloudboot.metadata.cosign=allow` to the image.
- Metadata says `enforce`, the command line says `warn` or `off`: init now
  **boots an unsigned plan**. Remove `cloudboot.cosign` from the command line, or
  set it to `enforce`.

### Which registries receive the credentials

The registry credentials are `rd.cloudboot.user` and `rd.cloudboot.pass`, or
`REGISTRY_USERNAME` and `REGISTRY_PASSWORD` in the environment, and the token in
`cloudboot.metadata.token`, whether it comes from the command line, Keystone or
the metadata document.

An image without a Cosign key sends them to every registry that a reference
names, but not to the other servers a registry
[redirects to](#redirects-to-another-server). An image that holds one sends them
only to:

- the registries of `cloudboot.plan` and `cloudboot.image`, as written on the
  image's own command line, not in the metadata document;
- those listed in `rd.cloudboot.hosts`, for example
  `rd.cloudboot.hosts=registry.example.com,mirror.example.com:5000`. The document
  cannot set this key. `*` allows every registry.

The host and port must be the same as in the reference; the case of the host and
of `http://` or `https://` does not matter. Over plain HTTP, the credentials are
sent only if `cloudboot.insecure` is `1`, or if the entry or the command line's
reference starts with `http://` or names `localhost` or `127.0.0.1`. Allowing a
registry also allows the token server it asks clients to log in to and, for a
`_service._proto` name, the servers its SRV records list. DNS chooses those
servers, and a plan can set the resolvers with `dns = […]`: to prevent that, set
`cloudboot.dns` on the command line or name the servers themselves.

Init pulls from any other registry without credentials, and logs a warning that
names the registry and this setting.

This is about registries only: init also sends the token to
`cloudboot.metadata.url`, on every image.

#### Redirects to another server

This applies to every image, with or without a Cosign key. A redirect to another
scheme, host or port is followed without the credentials, unless the list above
allows that server too. If it asks for a login, the pull fails, and the
error names the server. Add it to `rd.cloudboot.hosts` if it has the registry's
host name or a subdomain of it. With any other name, the redirected request never
carries the credentials, so the pull still fails if the registry redirects every
request; yet the token server it asks clients to log in to receives the username
and password, unless an HTTPS registry redirected the request through `http`. Name
that server in the reference instead of the registry that redirects.

Write the port as the redirect does: `cdn.example.com` does not match a redirect
to `cdn.example.com:443`. A server that the registry's SRV records list is not
allowed as the target of a redirect unless it is listed itself.

Do not add an `http` server that an HTTPS registry redirects to under its own host
name or a subdomain: once that server is allowed, the redirect would repeat the
credentials in clear, so it is refused. If that server needs a login, name it in
the reference, as `http://<host>`, instead of the registry that redirects.

#### Before upgrading

If the image uses credentials, with or without a key: earlier versions sent them
on when a registry redirected to a subdomain of its host name, to another port, or
from `http` to HTTPS on the same host. If such a server needs them, the pull now
fails, usually with a 401 or the error above. List that server in
`rd.cloudboot.hosts`. `*` allows every server.

Without a key, earlier versions also logged in to a server with an unrelated name
when a redirect led there and it answered 401. That login is now refused unless
the server is listed (see above).

If the image holds a key and uses credentials: earlier
versions sent them to every registry. List in `rd.cloudboot.hosts` each registry
that needs them and that `cloudboot.plan` or `cloudboot.image` on the command line
does not name, or init fails when that registry refuses the pull. Check in
particular:

- the registries of the artifacts and `subplan`s that a plan names;
- a plan embedded in the image: no registry is allowed by default;
- a plan that only the metadata document names, even if the document also gives
  the token;
- references that start with `http://`: list the registry as `http://<host>`;
- the servers that a registry redirects to under its own host name or a subdomain,
  if they need the credentials, except from HTTPS to `http` (see above).

## Limitations / TODO

- No IPv6 / no DHCPv6 yet.
- Cosign verification is **key-based only**. Keyless (Fulcio + Rekor) would
  add ~500 LOC and require network reachability to public CAs at boot.
- Plan HCL is intentionally minimal — variants by mac, hostname, dynamic
  evaluation contexts beyond LLDP are not implemented yet.

## A note on `github.com/go-coff/pe`

The pure-Go PE/COFF section appender lives in its own module
[`github.com/go-coff/pe`](https://github.com/go-coff/pe). It exposes a
single `Append([]byte, []Section) ([]byte, error)`, has no dependencies
outside the standard library, and ships a small CLI (`pe-objcopy`) that
covers the `objcopy --add-section` use case targeted by UKI assembly.
Targeted at the systemd UEFI stub shape (PE32+, pre-allocated header
padding, 8-char section names) but works on any conforming PE32/PE32+ that
has at least one free section-header slot within `SizeOfHeaders`.

For local development of both repos in parallel, cloud-boot's [go.mod](go.mod)
uses a `replace` directive pointing at the sibling checkout
`../go-coff/pe`. Drop the directive once the module is published.
