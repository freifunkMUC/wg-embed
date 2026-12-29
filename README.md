# wg-embed: an embeddable WireGuard-Go client

This module allows you to embed a WireGuard client into your Go application for easy tunnel setup.

Uses the Go userspace implementation of WireGuard by default, and optionally the Linux kernel module if available.

Supported OSes:
  - Linux

macOS builds and creates a userspace interface, but bringing it up and giving it
an address are no-ops there, so it is not a working tunnel without help from
outside this package. On Windows nothing is implemented: `New` and `NewWithOpts`
return an error wrapping `ErrUnsupportedPlatform`, rather than an interface that
would take the process down on first use.

## Usage

```go
wg, err := wgembed.NewWithOpts(wgembed.Options{
    InterfaceName:     "wg0",
    AllowKernelModule: true, // falls back to the embedded implementation
})
if err != nil {
    return err
}
defer wg.Close() // removes the interface again

port := 51820
if err := wg.LoadConfig(&wgembed.ConfigFile{
    Interface: wgembed.IfaceConfig{
        PrivateKey: privateKey,
        Address:    []string{"10.44.0.1/24", "fd48:4c4:7aa9::1/64"},
        ListenPort: &port,
    },
}); err != nil {
    return err
}

// no pre-shared key; the peer may use these addresses
if err := wg.AddPeer(peerPublicKey, "", []string{"10.44.0.2/32", "fd48:4c4:7aa9::2/128"}); err != nil {
    return err
}
```

`LoadConfig` configures the interface, gives it its addresses and brings it up.
It is meant to be called once; when it fails, `Close` the interface. It fails
when the listen port is in use, and when the MTU is below 1280 while the
interface has an IPv6 address.

`AddPeer` sets a peer: it adds it, or brings an existing one in line with the
arguments. The allowed IPs are replaced as a whole, and an empty pre-shared key
removes the key the peer has. An address that another peer has moves to this
one, as WireGuard does it - keeping addresses unique is up to the caller. When
`AddPeer` or `RemovePeer` return an error about a route, the peer itself was
changed.

The constructors return a `WireGuardInterface`. What they return has more
methods than the interface names - `Port`, `Device`, `Peer`, `HasPeer`, `Name`,
`SyncRoutes` - which are reached with a type assertion.

`Close` removes the interface. With the kernel module the kernel needs time for
every peer the interface still has, so closing one with thousands of peers can
take longer than a short shutdown timeout allows.

## Configuration files

`ReadConfig` reads a `wg-quick` style file: `PrivateKey`, `Address`,
`ListenPort`, `MTU` and `DNS` of the interface, and `PublicKey`, `AllowedIPs`
and `Endpoint` of the peers. Names are taken in any case, `Address`, `DNS` and
`AllowedIPs` may be repeated, and a file needs no peers. Everything else is
ignored - `PresharedKey`, `PersistentKeepalive`, `Table`, `FwMark`, the lifecycle
commands - and `DNS` is read but not applied. A port or an MTU that is no
number or out of range is an error.

## Interface names

`NewWithOpts` refuses a name that is already taken and returns an error wrapping
`ErrInterfaceExists`. That usually means a previous run was killed before it could
remove its interface - for example with host networking, where the interface
survives the process. wg-embed never removes such an interface itself, since the
name may belong to something else on the host; delete it with
`ip link delete <name>` if nothing else uses it.

## Routes

A peer's allowed IPs say what the peer may send - they do not make the kernel
send anything there. For peers inside the interface's own subnet that makes no
difference, since the interface's addresses come with a route each. A network
*behind* a peer - a site, a subnet router - needs a route of its own, which is
what `wg-quick` does with `Table = auto`.

Set `ManageRoutes` in `Options` and wg-embed keeps those routes in line with the
peers: it adds one for every allowed network the interface's addresses do not
already reach, and removes it again with the peer. The routes go into the main
table.

```go
wg, err := wgembed.NewWithOpts(wgembed.Options{
    InterfaceName:     "wg0",
    AllowKernelModule: true,
    ManageRoutes:      true,
})
```

Two things it deliberately does not do:

- **It never removes a route it did not add.** One set up by hand, or from a
  lifecycle command, stays - including when a peer wants the same network. A
  network that is routed to another interface already stays there, and a
  warning says that the peer will not be reached.
- **It never adds a default route.** `wg-quick` does for a client that tunnels
  everything; on a server that would send its own traffic, the tunnel's own
  packets included, into the tunnel. Only `0.0.0.0/0` and `::/0` are left out,
  though. Anything else is routed as it is allowed, `0.0.0.0/1` and
  `128.0.0.0/1` included, and so is a network more specific than one the host
  itself is in. A caller that takes allowed IPs from users has to check them.

The kernel drops the routes of an interface that goes down, and they do not come
back with it. Every sync puts back what is missing, and a sync follows every
change to the peers that can affect a route. To repair them without waiting for
such a change, call `SyncRoutes` from time to time:

```go
if routes, ok := wg.(interface{ SyncRoutes() error }); ok {
    err = routes.SyncRoutes()
}
```

Linux only - elsewhere the option does nothing.

## Secrets

The private key of an interface is secret and the library treats it that way:

- A configuration can be logged or printed without leaking it: `ConfigFile` and
  `IfaceConfig` leave the private key out with every `fmt` verb and in JSON.
  The key is in the `PrivateKey` field and nowhere else.
- Errors about a configuration file do not quote anything that looks like a key.
- `ReadConfig` warns when the file it reads may be read by anyone but its owner.
  Windows has no such permission bits, so nothing is said there.
- A pre-shared key that cannot be parsed is an error, never a log line - and
  never silently dropped, which used to leave the peer without the key the
  caller asked for.

## Tests

Tests that create interfaces need `CAP_NET_ADMIN` and `/dev/net/tun`. Run them in a
container, as CI does:

```bash
docker run --rm --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$PWD":/src -w /src -e WGEMBED_TEST_NETADMIN=1 \
  golang:1.27-trixie go test -race ./...
```

Without `WGEMBED_TEST_NETADMIN` those tests are skipped. With
`WGEMBED_TEST_KERNEL` set as well, a test that asks for the kernel module fails
when it gets the embedded implementation instead; without it, such a test
quietly runs against the fallback on a host that has no module. CI sets both
and fails when a test is skipped there.
