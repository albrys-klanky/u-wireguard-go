# Security Policy

## Reporting a Vulnerability

Please report suspected vulnerabilities in `u-wireguard-go` privately using GitHub Private Vulnerability Reporting in this repository rather than opening a public issue or pull request.

## Scope

- **In scope (`u-wireguard-go` additions):**
  - AmneziaWG 1.0–3.1 wire, header protection, CPS (`I1`–`I5`), junk, trailer, timer, and UAPI extensions (`device/awg_*.go`, `device/` integration, conditional WARP `reserved` isolation)
  - Bounds and validation checks (`conn/mark_unix.go`, `device/awg_range.go`)
- **Upstream `SagerNet/wireguard-go`:**
  - Issues in unmodified upstream WireGuard logic are tracked against `SagerNet/wireguard-go`.

## Sensitive Data Hygiene

Never include real WireGuard/AmneziaWG private keys, `header_protection_key`, pre-shared keys, credentials, or GitHub tokens in pull requests, logs, or test artifacts.
