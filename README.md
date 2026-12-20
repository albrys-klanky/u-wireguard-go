# u-wireguard-go

`u-wireguard-go` is an MIT-licensed fork of [`SagerNet/wireguard-go`](https://github.com/SagerNet/wireguard-go) with native **AmneziaWG 1.0 / 2.0 / 3.1** protocol support, maintained as a dedicated Go module for [`albrys-klanky/u-sing-box`](https://github.com/albrys-klanky/u-sing-box).

> **Not official upstream:** This module uses its own Go module path (`github.com/albrys-klanky/u-wireguard-go`) so consumers can run standard `SagerNet/wireguard-go` and AmneziaWG side-by-side without `replace` directives.

## Upstream Base & Alignment

| Component | Version / Commit |
| --- | --- |
| Upstream base (`SagerNet/wireguard-go`) | `afd160a056dc45a17d04fad4c4647fa7144f00c5` (exact commit pinned by `SagerNet/sing-box v1.14.9`) |
| AmneziaWG interoperability target | `amnezia-vpn/amneziawg-go` `v3.1.20261116` |
| Go module path | `github.com/albrys-klanky/u-wireguard-go` |
| Minimum Go version | `go 1.26.0` (aligned with `SagerNet/sing-box v1.14.9`) |

## Key Features

### Preserved `SagerNet/wireguard-go` API
All extensions required by `sing-box` remain intact:
- `conn.Bind` `offset` headroom support for zero-copy packet encapsulation.
- `device.InputPacket` and `device.InputPackets` fast paths.
- `SetEndpointResolverFunc` for dynamic peer endpoint resolution.
- Full gVisor userspace and Linux kernel TUN compatibility.

### AmneziaWG 1.0 / 2.0 / 3.1 Wire & UAPI Support
When obfuscation parameters are left unset, packet layouts fall back cleanly to standard WireGuard with no extra padding, junk, or obfuscation on the default path.

| UAPI Key | Scope | Description |
| --- | --- | --- |
| `jc`, `jmin`, `jmax` | Device | Handshake junk packet count and byte-length bounds. |
| `s1`, `s2`, `s3`, `s4` | Device | Random prefix padding lengths for initiation, response, cookie reply, and transport packets. |
| `h1`, `h2`, `h3`, `h4` | Device | Single values or `"min-max"` ranges for packet type headers. |
| `i1`–`i5` | Device | Custom Protocol Signature (CPS) packets sent before handshakes. Supported tags: `<b>` (static hex bytes), `<t>` (4-byte big-endian Unix timestamp), `<r N>`, `<rc N>`, and `<rd N>`. Legacy `<c>` counter tags are intentionally omitted to match `amnezia-vpn/amneziawg-go` `v3.1.20261116` (`device/obf.go`). |
| `header_protection_key` | Device | 32-byte ChaCha20 header protection key (requires `s1`–`s4 >= 12`). Applied via an immutable `atomic.Pointer[awgWireConfig]` snapshot for tear-free live `IpcSet` updates. |
| `content_padding_addition` | Device | Optional transport payload padding addition (`0` or `"min-max"` range). |
| `random_trailers` | Device | Appends random trailers within the peer UDP window. Destination equality checks compare endpoint values (`endpointsEqual`) so repeated identical endpoints preserve the learned window. |
| `disable_cookies` | Device | Disables under-load stateless `CookieReply` messages when set to `true`. |
| `rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts` | Device | Positive single values or `"min-max"` ranges (`min >= 1`), or `"0"`/`"(off)"` for defaults. Enforces `rekey_after_time` max `<` `reject_after_time` min. Session lifetimes are latched once per derived `Keypair`, and ranged `rekey_timeout` rate limiting uses deterministic bounds / latched `retransmitDuration` so initial handshakes and retransmits are never suppressed. |
| `persistent_keepalive_interval` | Peer | Positive single value or `"min-max"` range (`min >= 1`), or `"0"`/`"(off)"` to disable. |
| `reserved` | Peer | Cloudflare WARP 3-byte reserved header field as 6 hex characters (`peer.hasReserved()`). Incompatible combinations with AWG wire obfuscation are rejected explicitly. |

### Migration Notes
- `conn.Bind.SetReservedForEndpoint` is kept on the interface for `SagerNet/wireguard-go` API compatibility as a no-op in `StdNetBind` and `WinRingBind`. Use per-peer UAPI `reserved=<6 hex chars>` instead.
- Under-load stateless `CookieReply` messages (`SendHandshakeCookie`) do not stamp per-peer `reserved` bytes.

## Usage as a Go Module

```bash
go get github.com/albrys-klanky/u-wireguard-go@v0.0.8-u.1
```

> **Note on `-u.N` versions:** Go semver treats `-u.N` tags (such as `v0.0.8-u.1`) as prereleases, so `go get ...@latest` ignores them if a plain `vX.Y.Z` tag exists. Pin an explicit version when consuming this module.

Keep `github.com/sagernet/wireguard-go` unreplaced if your project uses both standard WireGuard and AmneziaWG:

```go
// Illustrative import aliases (rename as needed in your package):
import (
    awgconn "github.com/albrys-klanky/u-wireguard-go/conn"
    awgdevice "github.com/albrys-klanky/u-wireguard-go/device"
)

dev := awgdevice.NewDevice(ctx, tunDevice, awgconn.NewStdNetBind(nil), logger, 0)
err := dev.IpcSet(`private_key=<hex>
jc=4
jmin=40
jmax=70
s1=16
s2=16
s3=16
s4=16
h1=1000-2000
h2=2001-3000
h3=3001-4000
h4=4001-5000
header_protection_key=<64-hex-chars>
random_trailers=true
`)
```

## Development & Testing

```bash
# Verify module integrity
go mod verify

# Vet and run unit tests with race detector
go vet ./...
go test -race -count=1 ./...

# Cross-OS build checks (matches CI)
for target in windows/amd64 darwin/amd64 darwin/arm64 linux/arm64 freebsd/amd64; do
  GOOS="${target%/*}" GOARCH="${target#*/}" \
    go build ./conn/... ./device/... ./ipc/... ./ratelimiter/... ./replay/... ./rwcancel/... ./tai64n/... ./tun/...
done

# Vulnerability scan (Go toolchain)
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
govulncheck ./...

# Fuzz targets
go test -fuzz=FuzzAWGParseCPS -fuzztime=10s ./device
go test -fuzz=FuzzAWGParseUintRange -fuzztime=10s ./device
go test -fuzz=FuzzAWGReceiveAndDemux -fuzztime=10s ./device
```

## CI, Security & Releases

All workflows live in `.github/workflows/` with SHA-pinned actions and least-privilege permissions:

| Workflow | Purpose |
| --- | --- |
| `u-wireguard-go-ci.yml` | Module hygiene, `go mod verify`, `go vet`, 6-target cross-OS builds, and `go test -race -count=1 ./...`. |
| `codeql.yml` | CodeQL Go analysis (`security-extended`). |
| `govulncheck.yml` | Vulnerability scan (`govulncheck ./...`) on post-AWG branches. |
| `fuzz.yml` | Scheduled / manual `workflow_dispatch` fuzzing matrix across all 3 AWG fuzz targets. |
| `u-wireguard-go-release.yml` | Tag-triggered release pipeline (`v*`): `v0.x`/`v1.x` semver & `u-main` ancestry checks, cross-OS verification, deterministic source tarball + `SHA256SUMS`, GitHub build-provenance attestation, and idempotent draft-then-publish GitHub Releases. |

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting and security policy details.

### Cutting a Release
1. Ensure changes are merged into `u-main` and all required checks pass.
2. **Immutable releases** is enabled on this repository so published release tags and assets cannot be modified.
3. Push a valid Go semver tag for this `v0`/`v1` module path on `u-main` (no `/v2` suffix):
   - Plain `vX.Y.Z` or `vX.Y.Z-u.N` tags (e.g. `v0.0.8-u.1`) publish as normal GitHub Releases (note: Go semver still treats `-u.N` as a prerelease).
   - Tags with any additional suffix (e.g. `v0.0.8-u.1-rc.1`, `v0.0.8-u.1-beta2`) are marked as GitHub prereleases.
4. Note that Go consumers resolve this module directly from Git / Go module proxy; the release tarball (`u-wireguard-go-<version>-src.tar.gz`) and its GitHub build-provenance attestation are provided for auditing (attestation covers the tarball, not `SHA256SUMS`).
5. Verify published assets locally:
   ```bash
   sha256sum -c SHA256SUMS
   gh attestation verify u-wireguard-go-<version>-src.tar.gz -R albrys-klanky/u-wireguard-go
   ```

## License

MIT License (see [`LICENSE`](LICENSE)). Upstream copyrights from WireGuard LLC and `SagerNet/wireguard-go` contributors are preserved alongside `u-wireguard-go` / `u-sing-box` contributor notices.
