//go:build linux

package wgembed

import (
	"fmt"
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
func newTestInterface(t *testing.T, opts Options) (WireGuardInterface, string) {
	t.Helper()
	opts.InterfaceName = testInterfaceName(t)
	wg, err := NewWithOpts(opts)
	if err != nil {
		t.Fatalf("NewWithOpts: %v", err)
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
