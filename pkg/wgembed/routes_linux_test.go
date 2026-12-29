//go:build linux

package wgembed

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// routedNetworks returns the networks the kernel sends to the interface.
func routedNetworks(t *testing.T, name string) map[string]bool {
	t.Helper()
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("finding the interface: %v", err)
	}
	routes, err := netlink.RouteList(link, netlink.FAMILY_ALL)
	if err != nil {
		t.Fatalf("listing the routes: %v", err)
	}
	networks := map[string]bool{}
	for _, route := range routes {
		if route.Dst != nil {
			networks[route.Dst.String()] = true
		}
	}
	return networks
}

// A peer may be allowed to use a network that is not the interface's own - a
// site behind it. Without a route the kernel never sends anything there, and
// the peer's allowed IPs are a promise the server cannot keep.
func TestManageRoutesFollowsThePeers(t *testing.T) {
	requireNetAdmin(t)

	for _, allowKernel := range []bool{true, false} {
		t.Run(fmt.Sprintf("AllowKernelModule=%v", allowKernel), func(t *testing.T) {
			name := testInterfaceName(t)
			wg, err := NewWithOpts(Options{InterfaceName: name, AllowKernelModule: allowKernel, ManageRoutes: true})
			if err != nil {
				t.Fatalf("NewWithOpts: %v", err)
			}
			t.Cleanup(func() { _ = wg.Close() })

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

			// a route somebody else set up on the interface, as a lifecycle
			// command would
			link, err := netlink.LinkByName(name)
			if err != nil {
				t.Fatal(err)
			}
			_, foreign, err := net.ParseCIDR("10.222.0.0/24")
			if err != nil {
				t.Fatal(err)
			}
			if err := netlink.RouteAdd(&netlink.Route{
				LinkIndex: link.Attrs().Index, Dst: foreign, Scope: netlink.SCOPE_LINK,
			}); err != nil {
				t.Fatalf("adding the foreign route: %v", err)
			}

			peer, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				t.Fatal(err)
			}
			if err := wg.AddPeer(peer.PublicKey().String(), "", []string{"10.123.0.2/32", "192.168.77.0/24"}); err != nil {
				t.Fatalf("AddPeer: %v", err)
			}

			routed := routedNetworks(t, name)
			if !routed["192.168.77.0/24"] {
				t.Errorf("the network behind the peer is not routed to the interface: %v", routed)
			}
			// the interface's own address already reaches it
			if routed["10.123.0.2/32"] {
				t.Errorf("the peer's address inside the vpn subnet got a route of its own: %v", routed)
			}

			// removing the peer takes its network with it, and leaves what
			// somebody else set up alone
			if err := wg.RemovePeer(peer.PublicKey().String()); err != nil {
				t.Fatalf("RemovePeer: %v", err)
			}
			routed = routedNetworks(t, name)
			if routed["192.168.77.0/24"] {
				t.Errorf("the network is still routed after its peer was removed: %v", routed)
			}
			if !routed["10.222.0.0/24"] {
				t.Errorf("a route that was not ours was removed: %v", routed)
			}
		})
	}
}

// Without the option nothing is routed: an installation that manages its own
// routes must not find new ones appearing.
func TestManageRoutesIsOptIn(t *testing.T) {
	requireNetAdmin(t)

	name := testInterfaceName(t)
	wg, err := NewWithOpts(Options{InterfaceName: name, AllowKernelModule: true})
	if err != nil {
		t.Fatalf("NewWithOpts: %v", err)
	}
	t.Cleanup(func() { _ = wg.Close() })

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	port := 51820 + int(time.Now().UnixNano()%1000)
	if err := wg.LoadConfig(&ConfigFile{Interface: IfaceConfig{
		PrivateKey: key.String(),
		ListenPort: &port,
		Address:    []string{"10.124.0.1/24"},
	}}); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	peer, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := wg.AddPeer(peer.PublicKey().String(), "", []string{"192.168.78.0/24"}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}

	if routed := routedNetworks(t, name); routed["192.168.78.0/24"] {
		t.Errorf("a route was added although ManageRoutes is off: %v", routed)
	}
}

// Peers change concurrently - two admins, or events from several replicas.
// syncRoutes used to read the peers before taking its lock, so the pass that
// read first could remove the route the other one had just added.
//
// This does not reproduce that ordering reliably: the pass that takes the lock
// last usually read last as well, and then puts everything back. It is here as
// the only test that changes peers concurrently at all, and it would catch a
// sync that drops routes outright.
func TestManageRoutesSurvivesConcurrentPeers(t *testing.T) {
	requireNetAdmin(t)

	name := testInterfaceName(t)
	wg, err := NewWithOpts(Options{InterfaceName: name, AllowKernelModule: true, ManageRoutes: true})
	if err != nil {
		t.Fatalf("NewWithOpts: %v", err)
	}
	t.Cleanup(func() { _ = wg.Close() })

	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	port := 51820 + int(time.Now().UnixNano()%1000)
	if err := wg.LoadConfig(&ConfigFile{Interface: IfaceConfig{
		PrivateKey: key.String(),
		ListenPort: &port,
		Address:    []string{"10.125.0.1/24"},
	}}); err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	const peers = 12
	var wgGroup sync.WaitGroup
	errs := make(chan error, peers)
	for i := 0; i < peers; i++ {
		wgGroup.Add(1)
		go func(i int) {
			defer wgGroup.Done()
			peer, err := wgtypes.GeneratePrivateKey()
			if err != nil {
				errs <- err
				return
			}
			errs <- wg.AddPeer(peer.PublicKey().String(), "", []string{
				fmt.Sprintf("10.125.0.%d/32", i+2),
				fmt.Sprintf("192.168.%d.0/24", 100+i),
			})
		}(i)
	}
	wgGroup.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
	}

	routed := routedNetworks(t, name)
	for i := 0; i < peers; i++ {
		network := fmt.Sprintf("192.168.%d.0/24", 100+i)
		if !routed[network] {
			t.Errorf("%s is not routed although its peer was added: %v", network, routed)
		}
	}
}

// addTestRoute routes a network to the link the way an operator or a
// lifecycle command would.
func addTestRoute(t *testing.T, link netlink.Link, network string) {
	t.Helper()
	_, dst, err := net.ParseCIDR(network)
	if err != nil {
		t.Fatal(err)
	}
	route := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst}
	if dst.IP.To4() != nil {
		// what "ip route add ... dev ..." does for a route without a gateway
		route.Scope = netlink.SCOPE_LINK
	}
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatalf("routing %s to %s: %v", network, link.Attrs().Name, err)
	}
}

// otherInterface creates a second, unrelated interface that is up.
func otherInterface(t *testing.T) netlink.Link {
	t.Helper()
	attrs := netlink.NewLinkAttrs()
	attrs.Name = fmt.Sprintf("wgo%d", time.Now().UnixNano()%1_000_000_000)
	dummy := &netlink.Dummy{LinkAttrs: attrs}
	if err := netlink.LinkAdd(dummy); err != nil {
		if errors.Is(err, syscall.EOPNOTSUPP) {
			t.Skipf("the kernel has no dummy link support: %v", err)
		}
		t.Fatalf("creating the other interface: %v", err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(dummy) })
	link, err := netlink.LinkByName(attrs.Name)
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	return link
}

// A route that was there before a peer wanted the network is somebody else's:
// it must still be there when the peer is gone.
func TestManageRoutesLeavesAnExistingRouteAlone(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		wg, name := newTestInterface(t, Options{AllowKernelModule: allowKernel, ManageRoutes: true})
		loadTestConfig(t, wg, "10.123.0.1/24", "fd00:123::1/64")

		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		addTestRoute(t, link, "192.168.77.0/24")
		addTestRoute(t, link, "fd77::/64")

		peer := testKey(t).PublicKey().String()
		if err := wg.AddPeer(peer, "", []string{"192.168.77.0/24", "fd77::/64", "192.168.78.0/24"}); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
		if err := wg.RemovePeer(peer); err != nil {
			t.Fatalf("RemovePeer: %v", err)
		}

		routed := routedNetworks(t, name)
		for _, network := range []string{"192.168.77.0/24", "fd77::/64"} {
			if !routed[network] {
				t.Errorf("%s was routed before the peer came and is gone with it: %v", network, routed)
			}
		}
		if routed["192.168.78.0/24"] {
			t.Errorf("the route that was added for the peer is still there: %v", routed)
		}
	})
}

// A network that another interface has a route for cannot be routed to this
// one as well. Saying "routing ... to" was wrong then: nothing was.
func TestManageRoutesSaysWhenANetworkIsRoutedElsewhere(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		other := otherInterface(t)
		addTestRoute(t, other, "192.168.90.0/24")
		addTestRoute(t, other, "fd90::/64")

		wg, _ := newTestInterface(t, Options{AllowKernelModule: allowKernel, ManageRoutes: true})
		loadTestConfig(t, wg, "10.123.0.1/24", "fd00:123::1/64")

		hook := logrustest.NewGlobal()
		defer hook.Reset()

		peer := testKey(t).PublicKey().String()
		networks := []string{"192.168.90.0/24", "fd90::/64"}
		// twice: a second sync must not say it again
		for i := 0; i < 2; i++ {
			if err := wg.AddPeer(peer, "", networks); err != nil {
				t.Fatalf("AddPeer: %v", err)
			}
		}

		for _, network := range networks {
			warnings := 0
			for _, entry := range hook.AllEntries() {
				if !strings.Contains(entry.Message, network) {
					continue
				}
				if entry.Level == logrus.WarnLevel && strings.Contains(entry.Message, other.Attrs().Name) {
					warnings++
				}
				if strings.HasPrefix(entry.Message, "routing ") {
					t.Errorf("claims a route that does not exist: %q", entry.Message)
				}
			}
			if warnings != 1 {
				t.Errorf("%d warnings that %s is routed to %s, want 1", warnings, network, other.Attrs().Name)
			}
		}

		if err := wg.RemovePeer(peer); err != nil {
			t.Fatalf("RemovePeer: %v", err)
		}
		routed := routedNetworks(t, other.Attrs().Name)
		for _, network := range networks {
			if !routed[network] {
				t.Errorf("the other interface lost its route for %s: %v", network, routed)
			}
		}
	})
}

// The kernel drops every route of an interface that goes down, and they do
// not come back with it. The next sync has to notice: it used to trust its
// own record and leave the networks behind the peers unreachable.
func TestManageRoutesPutsBackWhatTheKernelDropped(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		wg, name := newTestInterface(t, Options{AllowKernelModule: allowKernel, ManageRoutes: true})
		loadTestConfig(t, wg, "10.123.0.1/24", "fd00:123::1/64")

		peer := testKey(t).PublicKey().String()
		networks := []string{"192.168.77.0/24", "fd77::/64"}
		if err := wg.AddPeer(peer, "", networks); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		requireRoutes := func(when string) {
			t.Helper()
			routed := routedNetworks(t, name)
			for _, network := range networks {
				if !routed[network] {
					t.Errorf("%s: %s is not routed: %v", when, network, routed)
				}
			}
		}
		requireRoutes("after adding the peer")

		downAndUp := func() {
			t.Helper()
			if err := netlink.LinkSetDown(link); err != nil {
				t.Fatal(err)
			}
			if err := netlink.LinkSetUp(link); err != nil {
				t.Fatal(err)
			}
			if routed := routedNetworks(t, name); routed[networks[0]] {
				t.Skipf("this kernel keeps the routes of a link that goes down: %v", routed)
			}
		}

		// a change to another peer is a sync
		downAndUp()
		if err := wg.AddPeer(testKey(t).PublicKey().String(), "", []string{"10.123.0.3/32"}); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
		requireRoutes("after down, up and a peer change")

		// and so is asking for one
		downAndUp()
		routes, ok := wg.(interface{ SyncRoutes() error })
		if !ok {
			t.Fatal("the interface has no SyncRoutes")
		}
		if err := routes.SyncRoutes(); err != nil {
			t.Fatalf("SyncRoutes: %v", err)
		}
		requireRoutes("after down, up and SyncRoutes")

		// a single route removed by hand
		_, dst, _ := net.ParseCIDR(networks[0])
		if err := netlink.RouteDel(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: dst, Scope: netlink.SCOPE_LINK}); err != nil {
			t.Fatalf("removing the route by hand: %v", err)
		}
		if err := routes.SyncRoutes(); err != nil {
			t.Fatalf("SyncRoutes: %v", err)
		}
		requireRoutes("after removing a route by hand")

		// the routes are still ours: they go with the peer
		if err := wg.RemovePeer(peer); err != nil {
			t.Fatalf("RemovePeer: %v", err)
		}
		routed := routedNetworks(t, name)
		for _, network := range networks {
			if routed[network] {
				t.Errorf("%s is still routed after its peer was removed: %v", network, routed)
			}
		}
	})
}

// The routes of the interface are read with a filter the kernel applies.
func TestLinkRoutesListsOnlyTheLink(t *testing.T) {
	requireNetAdmin(t)

	other := otherInterface(t)
	addTestRoute(t, other, "192.168.90.0/24")
	link := otherInterface(t)
	addTestRoute(t, link, "192.168.91.0/24")
	addTestRoute(t, link, "fd91::/64")

	routes, err := linkRoutes(link)
	if err != nil {
		t.Fatalf("linkRoutes: %v", err)
	}
	if !routes["192.168.91.0/24"] || !routes["fd91::/64"] || routes["192.168.90.0/24"] {
		t.Errorf("linkRoutes = %v", routes)
	}
}

// routeSyncs returns how often the interface has read all its peers to bring
// the routes in line.
func routeSyncs(t *testing.T, wg WireGuardInterface) int {
	t.Helper()
	var common *commonInterface
	switch implementation := wg.(type) {
	case *kernelInterface:
		common = &implementation.commonInterface
	case *userspaceInterface:
		common = &implementation.commonInterface
	default:
		t.Fatalf("unexpected implementation %T", wg)
	}
	common.routesMu.Lock()
	defer common.routesMu.Unlock()
	return common.routeSyncs
}

// A sync reads every peer. One per change made adding n peers read n*n/2 of
// them, although a peer inside the interface's own subnet needs no route and
// cannot take one away. Only a change that can affect a route syncs.
func TestManageRoutesSyncsOnlyWhenARouteCanChange(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		wg, name := newTestInterface(t, Options{AllowKernelModule: allowKernel, ManageRoutes: true})
		loadTestConfig(t, wg, "10.123.0.1/24", "fd00:123::1/64")
		afterLoad := routeSyncs(t, wg)

		inside := make([]string, 0, 20)
		for i := 0; i < 20; i++ {
			peer := testKey(t).PublicKey().String()
			inside = append(inside, peer)
			if err := wg.AddPeer(peer, "", []string{fmt.Sprintf("10.123.0.%d/32", i+2), fmt.Sprintf("fd00:123::%x/128", i+2)}); err != nil {
				t.Fatalf("AddPeer: %v", err)
			}
		}
		if err := wg.RemovePeer(inside[0]); err != nil {
			t.Fatalf("RemovePeer: %v", err)
		}
		if got := routeSyncs(t, wg) - afterLoad; got != 0 {
			t.Errorf("%d syncs for 21 changes to peers inside the interface's subnets, want 0", got)
		}

		// a network behind a peer is a reason to sync, and so is every
		// change while its route is there
		routed := testKey(t).PublicKey().String()
		if err := wg.AddPeer(routed, "", []string{"10.123.0.200/32", "192.168.77.0/24"}); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
		if !routedNetworks(t, name)["192.168.77.0/24"] {
			t.Fatal("the network behind the peer is not routed")
		}
		// the peer keeps its address and loses the network
		if err := wg.AddPeer(routed, "", []string{"10.123.0.200/32"}); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
		if routedNetworks(t, name)["192.168.77.0/24"] {
			t.Error("the route outlived the allowed IP it was for")
		}

		// a peer that is removed takes its route with it
		if err := wg.AddPeer(routed, "", []string{"192.168.78.0/24"}); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
		if err := wg.RemovePeer(routed); err != nil {
			t.Fatalf("RemovePeer: %v", err)
		}
		if routedNetworks(t, name)["192.168.78.0/24"] {
			t.Error("the route outlived its peer")
		}

		// nothing is ours any more: back to no syncs
		before := routeSyncs(t, wg)
		if err := wg.AddPeer(inside[1], "", []string{"10.123.0.3/32"}); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
		if got := routeSyncs(t, wg) - before; got != 0 {
			t.Errorf("%d syncs for a peer inside the subnet after the last route was removed, want 0", got)
		}
	})
}

// A route that could not be added is tried again at the next change,
// whatever that change is about.
func TestManageRoutesTriesAgainAfterAFailure(t *testing.T) {
	forEachImplementation(t, func(t *testing.T, allowKernel bool) {
		wg, name := newTestInterface(t, Options{AllowKernelModule: allowKernel, ManageRoutes: true})
		loadTestConfig(t, wg, "10.123.0.1/24")

		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		// no route can be added to a link that is down
		if err := netlink.LinkSetDown(link); err != nil {
			t.Fatal(err)
		}
		if err := wg.AddPeer(testKey(t).PublicKey().String(), "", []string{"192.168.77.0/24"}); err == nil {
			t.Fatal("AddPeer reported no error although the route could not be added")
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}

		if err := wg.AddPeer(testKey(t).PublicKey().String(), "", []string{"10.123.0.2/32"}); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
		if !routedNetworks(t, name)["192.168.77.0/24"] {
			t.Error("the route that failed was not tried again at the next change")
		}
	})
}
