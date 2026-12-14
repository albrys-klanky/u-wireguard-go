# u-wireguard-go

`u-wireguard-go` is an MIT-licensed fork of [`SagerNet/wireguard-go`](https://github.com/SagerNet/wireguard-go) (branched from commit `afd160a056dc45a17d04fad4c4647fa7144f00c5`) with native **AmneziaWG 1.0 / 2.0 / 3.1** protocol support for [`albrys-klanky/u-sing-box`](https://github.com/albrys-klanky/u-sing-box).

## Design & Compatibility

- Preserves all `SagerNet/wireguard-go` extensions required by `sing-box` (`conn.Bind` offset headroom, `device.InputPacket` / `InputPackets`, `SetEndpointResolverFunc`, and gVisor / system TUN integration).
- Implements the full AmneziaWG 1.0 / 2.0 / 3.1 wire and UAPI surface (`jc`, `jmin`, `jmax`, `s1`–`s4`, single and ranged `h1`–`h4`, CPS tags `i1`–`i5`, ChaCha20 `header_protection_key`, `content_padding_addition`, `random_trailers`, `disable_cookies`, ranged `persistent_keepalive_interval`, and custom timer keys) compatible with `amnezia-vpn/amneziawg-go` `v3.1.20261116`.
- Isolates Cloudflare WARP `reserved` byte handling inside `device/` gated strictly per peer (`peer.hasReserved()`) so `conn.Bind` remains clean and incompatible combinations with AWG wire obfuscation are rejected explicitly.
- Falls back cleanly to standard WireGuard packet layouts and zero data-path RNG calls when AWG obfuscation options are left unset.

## License

MIT License (see [`LICENSE`](LICENSE)). Upstream copyrights from WireGuard LLC and SagerNet/wireguard-go contributors are preserved alongside `u-wireguard-go` / `u-sing-box` contributor notices.
