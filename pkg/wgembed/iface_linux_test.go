//go:build linux

package wgembed

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// These tests create network interfaces and need CAP_NET_ADMIN and /dev/net/tun,
// e.g. `docker run --cap-add NET_ADMIN --device /dev/net/tun` or `sudo -E go test`.
func requireNetAdmin(t *testing.T) {
	t.Helper()
	if os.Getenv("WGEMBED_TEST_NETADMIN") == "" {
		t.Skip("WGEMBED_TEST_NETADMIN not set")
	}
}

func testInterfaceName(t *testing.T) string {
	t.Helper()
	// interface names are limited to 15 bytes
	name := fmt.Sprintf("wgt%d", time.Now().UnixNano()%1_000_000_000)
	t.Cleanup(func() {
		if link, err := netlink.LinkByName(name); err == nil {
			_ = netlink.LinkDel(link)
		}
	})
	return name
}

// An interface left over from a run that was killed - with hostNetwork it
// survives in the host namespace - used to end in a misleading "failed to
// create TUN device: invalid argument". The name may just as well belong to
// something else on the host, so it must be reported, never removed.
func TestNewWithOptsRejectsExistingInterface(t *testing.T) {
	requireNetAdmin(t)

	for _, allowKernel := range []bool{true, false} {
		t.Run(fmt.Sprintf("AllowKernelModule=%v", allowKernel), func(t *testing.T) {
			name := testInterfaceName(t)
			attrs := netlink.NewLinkAttrs()
			attrs.Name = name
			if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
				if errors.Is(err, syscall.EOPNOTSUPP) {
					t.Skipf("the kernel has no dummy link support: %v", err)
				}
				t.Fatalf("creating the occupying dummy link: %v", err)
			}

			wg, err := NewWithOpts(Options{InterfaceName: name, AllowKernelModule: allowKernel})
			if err == nil {
				_ = wg.Close()
				t.Fatal("NewWithOpts must fail when the interface name is taken")
			}
			if !errors.Is(err, ErrInterfaceExists) {
				t.Errorf("error is not ErrInterfaceExists: %v", err)
			}
			if !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "ip link delete") {
				t.Errorf("error should name the interface and how to remove it: %v", err)
			}

			link, lookupErr := netlink.LinkByName(name)
			if lookupErr != nil {
				t.Fatalf("the existing interface was removed: %v", lookupErr)
			}
			if link.Type() != "dummy" {
				t.Errorf("the existing interface was replaced by a %q link", link.Type())
			}
		})
	}
}

func TestNewWithOptsCreatesAndRemovesInterface(t *testing.T) {
	requireNetAdmin(t)

	for _, allowKernel := range []bool{true, false} {
		t.Run(fmt.Sprintf("AllowKernelModule=%v", allowKernel), func(t *testing.T) {
			name := testInterfaceName(t)
			wg, err := NewWithOpts(Options{InterfaceName: name, AllowKernelModule: allowKernel})
			if err != nil {
				t.Fatalf("NewWithOpts: %v", err)
			}
			if _, err := netlink.LinkByName(name); err != nil {
				t.Fatalf("interface not created: %v", err)
			}

			// configure it for real: for the userspace implementation this goes
			// through the UAPI socket, so a dead configuration listener shows up
			key, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatal(err)
			}
			port := 51820 + int(time.Now().UnixNano()%1000)
			if err := wg.LoadConfig(&ConfigFile{Interface: IfaceConfig{
				PrivateKey: key.String(),
				ListenPort: &port,
				Address:    []string{"10.123.0.1/24"},
			}}); err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			peer, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatal(err)
			}
			if err := wg.AddPeer(peer.PublicKey().String(), "", []string{"10.123.0.2/32"}); err != nil {
				t.Fatalf("AddPeer: %v", err)
			}
			peers, err := wg.ListPeers()
			if err != nil || len(peers) != 1 {
				t.Fatalf("ListPeers = %d peers, %v", len(peers), err)
			}
			if got, err := wg.PublicKey(); err != nil || got != key.PublicKey().String() {
				t.Fatalf("PublicKey = %q, %v", got, err)
			}

			// closing twice must be harmless
			if err := wg.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
			_ = wg.Close()

			deadline := time.Now().Add(5 * time.Second)
			for {
				if _, err := netlink.LinkByName(name); err != nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("interface still exists after Close")
				}
				time.Sleep(50 * time.Millisecond)
			}

			// the name is free again, so a restart works
			again, err := NewWithOpts(Options{InterfaceName: name, AllowKernelModule: allowKernel})
			if err != nil {
				t.Fatalf("recreating after Close: %v", err)
			}
			_ = again.Close()
		})
	}
}

// A listen port that another socket holds must fail LoadConfig. With the
// kernel module it always did. wireguard-go only logged it and then, now and
// again, came up on a random port instead: the interface looked healthy and
// no client could connect.
func TestLoadConfigFailsWhenTheListenPortIsInUse(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		taken, err := net.ListenPacket("udp", ":0")
		if err != nil {
			t.Fatalf("taking a port: %v", err)
		}
		defer func() { _ = taken.Close() }()
		port := taken.LocalAddr().(*net.UDPAddr).Port

		wg, _ := newTestInterface(t, Options{AllowKernelModule: allowKernel})
		err = wg.LoadConfig(&ConfigFile{Interface: IfaceConfig{
			PrivateKey: testKey(t).String(),
			ListenPort: &port,
			Address:    []string{"10.123.0.1/24"},
		}})
		if err == nil {
			t.Fatalf("LoadConfig succeeded although port %d is in use", port)
		}
		t.Logf("LoadConfig: %v", err)
	})
}

// The port asked for is the port listened on, and without one both
// implementations pick one.
func TestLoadConfigListensOnTheConfiguredPort(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		free, err := net.ListenPacket("udp", ":0")
		if err != nil {
			t.Fatal(err)
		}
		port := free.LocalAddr().(*net.UDPAddr).Port
		_ = free.Close()

		for _, listenPort := range []*int{&port, nil} {
			wg, _ := newTestInterface(t, Options{AllowKernelModule: allowKernel})
			if err := wg.LoadConfig(&ConfigFile{Interface: IfaceConfig{
				PrivateKey: testKey(t).String(),
				ListenPort: listenPort,
				Address:    []string{"10.123.0.1/24"},
			}}); err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			got, err := wg.(interface{ Port() (int, error) }).Port()
			if err != nil {
				t.Fatalf("Port: %v", err)
			}
			if listenPort != nil && got != port {
				t.Errorf("listening on port %d, configured %d", got, port)
			}
			if listenPort == nil && got == 0 {
				t.Error("no listen port was chosen")
			}
			_ = wg.Close()
			time.Sleep(2 * time.Millisecond) // the next interface gets a name of its own
		}
	})
}

// An interface that was removed from outside is gone, whatever still answers
// for it: wireguard-go's configuration socket does, so Ping used to stay fine
// and a health check built on it never noticed.
func TestPingNoticesARemovedInterface(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		wg, name := newTestInterface(t, Options{AllowKernelModule: allowKernel})
		loadTestConfig(t, wg, "10.123.0.1/24")
		if err := wg.Ping(); err != nil {
			t.Fatalf("Ping of a healthy interface: %v", err)
		}

		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkDel(link); err != nil {
			t.Fatalf("removing the interface: %v", err)
		}

		if err := wg.Ping(); err == nil {
			t.Error("Ping succeeds although the interface no longer exists")
		}
		// and closing what is left must still work
		_ = wg.Close()
	})
}

// Close removes the interface it created - not whatever carries the name by
// then. The kernel implementation looked the name up and deleted what it
// found.
func TestCloseLeavesAnotherInterfaceOfTheSameNameAlone(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		wg, name := newTestInterface(t, Options{AllowKernelModule: allowKernel})
		loadTestConfig(t, wg, "10.123.0.1/24")

		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkDel(link); err != nil {
			t.Fatalf("removing the interface: %v", err)
		}
		// wireguard-go notices on its own time that its device is gone
		time.Sleep(200 * time.Millisecond)

		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
			if errors.Is(err, syscall.EOPNOTSUPP) {
				t.Skipf("the kernel has no dummy link support: %v", err)
			}
			t.Fatalf("creating another interface of the same name: %v", err)
		}

		if err := wg.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if _, err := netlink.LinkByName(name); err != nil {
			t.Errorf("Close removed an interface it did not create: %v", err)
		}
	})
}

// Closing after the interface was removed from outside has nothing left to
// remove, which is no reason to fail - or to keep the client open.
func TestCloseAfterTheInterfaceWasRemoved(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		wg, name := newTestInterface(t, Options{AllowKernelModule: allowKernel})
		loadTestConfig(t, wg, "10.123.0.1/24")

		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkDel(link); err != nil {
			t.Fatalf("removing the interface: %v", err)
		}
		if err := wg.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if _, err := wg.ListPeers(); err == nil {
			t.Error("the interface still answers after Close")
		}
	})
}

// Below 1280 the kernel switches IPv6 off on a link. An interface with an
// IPv6 address and such an MTU came up without the address, and LoadConfig
// said nothing.
func TestLoadConfigRefusesAnMTUTooSmallForIPv6(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		load := func(mtu int, addresses ...string) (string, error) {
			t.Helper()
			wg, name := newTestInterface(t, Options{AllowKernelModule: allowKernel})
			port := 51820 + int(time.Now().UnixNano()%1000)
			err := wg.LoadConfig(&ConfigFile{Interface: IfaceConfig{
				PrivateKey: testKey(t).String(),
				ListenPort: &port,
				MTU:        &mtu,
				Address:    addresses,
			}})
			return name, err
		}
		addressCount := func(name string, family int) int {
			t.Helper()
			link, err := netlink.LinkByName(name)
			if err != nil {
				t.Fatal(err)
			}
			addresses, err := netlink.AddrList(link, family)
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for _, address := range addresses {
				if !address.IP.IsLinkLocalUnicast() {
					count++
				}
			}
			return count
		}

		name, err := load(1279, "10.123.0.1/24", "fd00:123::1/64")
		if err == nil {
			t.Errorf("an MTU of 1279 with an IPv6 address was accepted; the interface has %d IPv6 addresses",
				addressCount(name, netlink.FAMILY_V6))
		} else if !strings.Contains(err.Error(), "1279") || !strings.Contains(err.Error(), "fd00:123::1/64") {
			t.Errorf("the error names neither the MTU nor the address: %v", err)
		} else if addressCount(name, netlink.FAMILY_V4) != 0 {
			t.Error("the interface was configured in part before the MTU was refused")
		}

		name, err = load(1280, "10.123.0.1/24", "fd00:123::1/64")
		if err != nil {
			t.Fatalf("an MTU of 1280 with an IPv6 address: %v", err)
		}
		if got := addressCount(name, netlink.FAMILY_V6); got != 1 {
			t.Errorf("%d IPv6 addresses with an MTU of 1280, want 1", got)
		}

		if _, err = load(1200, "10.123.0.1/24"); err != nil {
			t.Errorf("an MTU of 1200 without an IPv6 address: %v", err)
		}
	})
}
