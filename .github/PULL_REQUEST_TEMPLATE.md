## Summary
<!-- Describe the change and motivation -->

## Verification Checklist
- [ ] `go mod verify`, `go vet ./...`, and `go test -race -count=1 ./...` pass
- [ ] `device/` and `conn/` preserve `SagerNet/wireguard-go` API compatibility (`Bind.Send` offset, `InputPacket`, `SetEndpointResolverFunc`)
- [ ] No private keys, `header_protection_key`, WARP credentials, passwords, or tokens are included
