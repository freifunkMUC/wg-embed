package wgembed_test

import (
	"log"

	"github.com/freifunkMUC/wg-embed/pkg/wgembed"
)

// A server interface with one peer. It needs CAP_NET_ADMIN, so it is compiled
// with the tests and not run.
func Example() {
	server, err := wgembed.NewKeyPair()
	if err != nil {
		log.Fatal(err)
	}
	client, err := wgembed.NewKeyPair()
	if err != nil {
		log.Fatal(err)
	}

	wg, err := wgembed.NewWithOpts(wgembed.Options{
		InterfaceName:     "wg0",
		AllowKernelModule: true,
		ManageRoutes:      true,
	})
	if err != nil {
		log.Fatal(err)
	}
	// removes the interface again
	defer func() { _ = wg.Close() }()

	port := 51820
	if err := wg.LoadConfig(&wgembed.ConfigFile{
		Interface: wgembed.IfaceConfig{
			PrivateKey: server.PrivateKey,
			Address:    []string{"10.44.0.1/24", "fd48:4c4:7aa9::1/64"},
			ListenPort: &port,
		},
	}); err != nil {
		log.Print(err)
		return
	}

	// No pre-shared key. The first two are the peer's own addresses; the
	// third is a network behind it, which ManageRoutes adds a route for.
	if err := wg.AddPeer(client.PublicKey, "", []string{"10.44.0.2/32", "fd48:4c4:7aa9::2/128", "192.168.7.0/24"}); err != nil {
		log.Print(err)
		return
	}

	peers, err := wg.ListPeers()
	if err != nil {
		log.Print(err)
		return
	}
	log.Printf("%d peer(s)", len(peers))
}
