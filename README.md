# u-wireguard-go

`u-wireguard-go` is an MIT-licensed fork of [`SagerNet/wireguard-go`](https://github.com/SagerNet/wireguard-go) (branched from commit `afd160a056dc45a17d04fad4c4647fa7144f00c5`) with native **AmneziaWG 1.0 / 2.0 / 3.1** protocol support for [`albrys-klanky/u-sing-box`](https://github.com/albrys-klanky/u-sing-box).

## Design & Compatibility

- Preserves all `SagerNet/wireguard-go` extensions required by `sing-box` (`conn.Bind` offset headroom, `device.InputPacket` / `InputPackets`, `SetEndpointResolverFunc`, and gVisor / system TUN integration).
- Implements the AmneziaWG 1.0 / 2.0 / 3.1 wire and UAPI surface (`jc`, `jmin`, `jmax`, `s1`–`s4`, single and ranged `h1`–`h4`, CPS packets `i1`–`i5`, ChaCha20 `header_protection_key`, `content_padding_addition`, `random_trailers`, `disable_cookies`, ranged `persistent_keepalive_interval`, and custom timer keys) compatible with `amnezia-vpn/amneziawg-go` `v3.1.20261116`.
  - Supported CPS tags in `i1`–`i5`: `<b>` (static hex bytes), `<t>` (4-byte big-endian Unix timestamp), `<r N>`, `<rc N>`, and `<rd N>`. The legacy `<c>` counter tag is intentionally omitted to match `amnezia-vpn/amneziawg-go` `v3.1.20261116` (`device/obf.go`), which does not implement `<c>` either.
  - Device timer keys (`rekey_after_time`, `rekey_timeout`, `reject_after_time`, `keepalive_timeout`, `max_handshake_attempts`) and `persistent_keepalive_interval` support either `"0"`/`"(off)"` (default/disabled) or positive single/ranged values (`min >= 1`), with `rekey_after_time` max strictly less than `reject_after_time` min; session lifetimes are latched once per derived `Keypair`.
- Isolates Cloudflare WARP `reserved` byte handling inside `device/` via per-peer UAPI `reserved=<6 hex chars>` (`peer.hasReserved()`), rejecting incompatible combinations with AWG wire obfuscation explicitly:
  - **Migration note:** `conn.Bind.SetReservedForEndpoint` is retained on the interface for `SagerNet/wireguard-go` API compatibility as a no-op in `StdNetBind`/`WinRingBind`.
  - Under-load stateless `CookieReply` messages (`SendHandshakeCookie`) do not stamp per-peer `reserved` bytes.
- Falls back cleanly to standard WireGuard packet layouts and zero data-path RNG calls when AWG obfuscation options are left unset.

## License

MIT License (see [`LICENSE`](LICENSE)). Upstream copyrights from WireGuard LLC and SagerNet/wireguard-go contributors are preserved alongside `u-wireguard-go` / `u-sing-box` contributor notices.
