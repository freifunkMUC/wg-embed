//go:build linux

package wgembed

import (
	"fmt"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// forEachImplementation runs the test against the kernel module and against
// the embedded Go implementation: callers get one or the other and must see
// the same behaviour from both.
func forEachImplementation(t *testing.T, test func(t *testing.T, allowKernel bool)) {
	t.Helper()
	requireNetAdmin(t)
	for _, allowKernel := range []bool{true, false} {
		t.Run(fmt.Sprintf("AllowKernelModule=%v", allowKernel), func(t *testing.T) {
			test(t, allowKernel)
		})
	}
}

// newTestInterface creates an interface that is closed when the test ends.
//
// A host without the kernel module gets the embedded implementation for
// AllowKernelModule as well, and every test then passes without the kernel
// code having run. WGEMBED_TEST_KERNEL says that the module has to be there.
func newTestInterface(t *testing.T, opts Options) (WireGuardInterface, string) {
	t.Helper()
	opts.InterfaceName = testInterfaceName(t)
	wg, err := NewWithOpts(opts)
	if err != nil {
		t.Fatalf("NewWithOpts: %v", err)
	}
	if _, isKernel := wg.(*kernelInterface); opts.AllowKernelModule && !isKernel && os.Getenv("WGEMBED_TEST_KERNEL") != "" {
		_ = wg.Close()
		t.Fatalf("asked for the kernel implementation and got %T", wg)
	}
	t.Cleanup(func() { _ = wg.Close() })
	return wg, opts.InterfaceName
}

// loadTestConfig configures the interface with a fresh key, a port of its own
// and the given addresses.
func loadTestConfig(t *testing.T, wg WireGuardInterface, addresses ...string) {
	t.Helper()
	port := 51820 + int(time.Now().UnixNano()%1000)
	if err := wg.LoadConfig(&ConfigFile{Interface: IfaceConfig{
		PrivateKey: testKey(t).String(),
		ListenPort: &port,
		Address:    addresses,
	}}); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
}

func onlyPeer(t *testing.T, wg WireGuardInterface) wgtypes.Peer {
	t.Helper()
	peers, err := wg.ListPeers()
	if err != nil {
		t.Fatalf("ListPeers: %v", err)
	}
	if len(peers) != 1 {
		t.Fatalf("the interface has %d peers, want 1", len(peers))
	}
	return peers[0]
}

// A peer that had a pre-shared key and is set again without one must lose it:
// the client no longer has the key either, and with the old one still in
// place no handshake would ever complete.
func TestAddPeerWithoutPresharedKeyRemovesIt(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		wg, _ := newTestInterface(t, Options{AllowKernelModule: allowKernel})
		loadTestConfig(t, wg, "10.123.0.1/24")

		peer := testKey(t).PublicKey().String()
		psk := testKey(t)
		if err := wg.AddPeer(peer, psk.String(), []string{"10.123.0.2/32"}); err != nil {
			t.Fatalf("AddPeer with a pre-shared key: %v", err)
		}
		if got := onlyPeer(t, wg).PresharedKey; got != psk {
			t.Fatal("the pre-shared key was not set")
		}

		if err := wg.AddPeer(peer, "", []string{"10.123.0.2/32"}); err != nil {
			t.Fatalf("AddPeer without a pre-shared key: %v", err)
		}
		if got := onlyPeer(t, wg).PresharedKey; got != (wgtypes.Key{}) {
			t.Error("the peer still has the pre-shared key it was set without")
		}
	})
}

func allowedIPs(peer wgtypes.Peer) []string {
	networks := make([]string, 0, len(peer.AllowedIPs))
	for _, allowed := range peer.AllowedIPs {
		networks = append(networks, allowed.String())
	}
	sort.Strings(networks)
	return networks
}

// The kernel refused an IPv4-mapped network after it had already replaced
// the peer's addresses with the ones before it in the list, and wireguard-go
// took it as IPv4. Both get the IPv4 network now.
func TestAddPeerTakesIPv4MappedNetworksAsIPv4(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		wg, _ := newTestInterface(t, Options{AllowKernelModule: allowKernel})
		loadTestConfig(t, wg, "10.123.0.1/24")

		peer := testKey(t).PublicKey().String()
		if err := wg.AddPeer(peer, "", []string{"fd00:123::2/128", "::ffff:10.123.0.2/128", "::ffff:192.168.77.9/120"}); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
		want := []string{"10.123.0.2/32", "192.168.77.0/24", "fd00:123::2/128"}
		if got := allowedIPs(onlyPeer(t, wg)); !reflect.DeepEqual(got, want) {
			t.Errorf("allowed IPs = %v, want %v", got, want)
		}
	})
}

// An error from the interface used to come back bare - "invalid argument" -
// with nothing to tell which of many peers it was about.
func TestPeerErrorsNameThePeer(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		wg, _ := newTestInterface(t, Options{AllowKernelModule: allowKernel})
		loadTestConfig(t, wg, "10.123.0.1/24")
		if err := wg.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		peer := testKey(t).PublicKey().String()
		err := wg.AddPeer(peer, "", []string{"10.123.0.2/32"})
		if err == nil || !strings.Contains(err.Error(), peer) {
			t.Errorf("AddPeer on a closed interface: %v", err)
		}
		err = wg.RemovePeer(peer)
		if err == nil || !strings.Contains(err.Error(), peer) {
			t.Errorf("RemovePeer on a closed interface: %v", err)
		}
		err = wg.AddPeer(peer, "", []string{"10.123.0.2"})
		if err == nil || !strings.Contains(err.Error(), peer) {
			t.Errorf("AddPeer with a bad address: %v", err)
		}
	})
}

func manyNetworks(second int, count int) []string {
	networks := make([]string, 0, count)
	for i := 0; i < count; i++ {
		networks = append(networks, fmt.Sprintf("10.%d.%d.%d/32", second, i/250, i%250+1))
	}
	return networks
}

// A peer with more than 256 allowed IPs reaches the kernel in several
// requests. Two changes to it at once used to interleave: the peer ended up
// with addresses from both, or came back after it had been removed, without
// its pre-shared key.
func TestConcurrentChangesToALargePeerDoNotMix(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		wg, _ := newTestInterface(t, Options{AllowKernelModule: allowKernel})
		loadTestConfig(t, wg, "10.123.0.1/24")

		peer := testKey(t).PublicKey().String()
		psk := testKey(t)
		const count = 1500
		lists := [][]string{manyNetworks(100, count), manyNetworks(101, count)}

		for round := 0; round < 15; round++ {
			var group sync.WaitGroup
			for _, list := range lists {
				group.Add(1)
				go func(list []string) {
					defer group.Done()
					if err := wg.AddPeer(peer, psk.String(), list); err != nil {
						t.Errorf("AddPeer: %v", err)
					}
				}(list)
			}
			group.Wait()

			got := onlyPeer(t, wg)
			first, second := 0, 0
			for _, allowed := range got.AllowedIPs {
				if allowed.IP.To4()[1] == 100 {
					first++
				} else {
					second++
				}
			}
			if (first != count || second != 0) && (first != 0 || second != count) {
				t.Fatalf("round %d: the peer has %d addresses of one list and %d of the other", round, first, second)
			}
		}

		for round := 0; round < 15; round++ {
			var group sync.WaitGroup
			group.Add(2)
			go func() {
				defer group.Done()
				if err := wg.AddPeer(peer, psk.String(), lists[0]); err != nil {
					t.Errorf("AddPeer: %v", err)
				}
			}()
			go func() {
				defer group.Done()
				time.Sleep(time.Duration(round*50) * time.Microsecond)
				if err := wg.RemovePeer(peer); err != nil {
					t.Errorf("RemovePeer: %v", err)
				}
			}()
			group.Wait()

			peers, err := wg.ListPeers()
			if err != nil {
				t.Fatalf("ListPeers: %v", err)
			}
			if len(peers) == 0 {
				continue
			}
			if len(peers[0].AllowedIPs) != count || peers[0].PresharedKey != psk {
				t.Fatalf("round %d: a removed peer is back with %d of %d addresses, pre-shared key set: %v",
					round, len(peers[0].AllowedIPs), count, peers[0].PresharedKey == psk)
			}
		}
	})
}
