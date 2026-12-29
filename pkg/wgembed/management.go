package wgembed

import (
	"fmt"
	"net"

	"github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// AddPeer sets a peer: it adds the peer if the interface does not have it and
// brings an existing one in line with the arguments. The allowed IPs are
// replaced by addressCIDR as a whole, and so is the pre-shared key: an empty
// presharedKey removes the key the peer has. Endpoint and keepalive of an
// existing peer are left alone.
//
// The subnet sizes in addressCIDR should be /32 for IPv4 and /128 for IPv6,
// as the whole subnet will be added to AllowedIPs for this device.
func (wg *commonInterface) AddPeer(publicKey string, presharedKey string, addressCIDR []string) error {
	wgPublicKey, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		return fmt.Errorf("bad public key %v: %w", publicKey, err)
	}

	// The zero key is how WireGuard spells "no pre-shared key". Leaving the
	// field unset instead would keep whatever key the peer has.
	wgPresharedKey := &wgtypes.Key{}
	if len(presharedKey) != 0 {
		psk, err := wgtypes.ParseKey(presharedKey)
		if err != nil {
			// The key itself is never part of the message: it is secret, and
			// a log line travels further than this process. Nor is it ignored
			// any more - the peer would end up without the pre-shared key the
			// caller asked for, and the client, which has it, could never
			// complete a handshake. wgtypes reports the size or the position
			// of the bad character, never the value.
			return fmt.Errorf("bad pre-shared key for peer %s: %w", publicKey, err)
		}
		wgPresharedKey = &psk
	}

	parsedAddresses := make([]net.IPNet, 0, len(addressCIDR))
	for _, addr := range addressCIDR {
		allowedIPs, err := parseAllowedIP(addr)
		if err != nil {
			return fmt.Errorf("bad CIDR value for AllowedIPs %q of peer %s: %w", addr, publicKey, err)
		}
		parsedAddresses = append(parsedAddresses, allowedIPs)
	}

	if err := wg.configure(func(config *wgtypes.Config) error {
		config.ReplacePeers = false
		config.Peers = []wgtypes.PeerConfig{
			{
				PublicKey:         wgPublicKey,
				PresharedKey:      wgPresharedKey,
				AllowedIPs:        parsedAddresses,
				ReplaceAllowedIPs: true,
			},
		}
		return nil
	}); err != nil {
		return fmt.Errorf("failed to set peer %s: %w", publicKey, err)
	}

	// The peer may be allowed to use a network that is not the interface's
	// own: without a route the kernel would never send anything there.
	return wg.syncRoutesAfter(parsedAddresses)
}

// ListPeers returns the peers as the interface has them.
func (wg *commonInterface) ListPeers() ([]wgtypes.Peer, error) {
	device, err := wg.Device()
	if err != nil {
		return nil, err
	}
	return device.Peers, nil
}

// RemovePeer removes a peer. A peer the interface does not have is not an
// error.
func (wg *commonInterface) RemovePeer(publicKey string) error {
	key, err := wgtypes.ParseKey(publicKey)
	if err != nil {
		return fmt.Errorf("bad public key: %w", err)
	}
	if err := wg.configure(func(config *wgtypes.Config) error {
		config.ReplacePeers = false
		config.Peers = []wgtypes.PeerConfig{
			{
				Remove:    true,
				PublicKey: key,
			},
		}
		return nil
	}); err != nil {
		return fmt.Errorf("failed to remove peer %s: %w", publicKey, err)
	}

	// Whatever was routed here for this peer alone goes with it.
	return wg.syncRoutesAfter(nil)
}

// HasPeer reports whether the interface has a peer with this key. It also
// says false, and logs the reason, when the interface cannot be read: use
// Peer to tell the two apart.
func (wg *commonInterface) HasPeer(publicKey string) bool {
	peers, err := wg.ListPeers()
	if err != nil {
		logrus.Error(fmt.Errorf("failed to list peers: %w", err))
		return false
	}
	for _, peer := range peers {
		if peer.PublicKey.String() == publicKey {
			return true
		}
	}
	return false
}

// Peer returns the peer with this key as the interface has it.
func (wg *commonInterface) Peer(publicKey string) (*wgtypes.Peer, error) {
	peers, err := wg.ListPeers()
	if err != nil {
		return nil, err
	}
	for _, peer := range peers {
		if peer.PublicKey.String() == publicKey {
			return &peer, nil
		}
	}
	return nil, fmt.Errorf("peer with public key '%s' not found", publicKey)
}

// PublicKey returns the currently configured wireguard public key
func (wg *commonInterface) PublicKey() (string, error) {
	device, err := wg.Device()
	if err != nil {
		return "", err
	}
	return device.PublicKey.String(), nil
}

// Port returns the port the interface listens on.
func (wg *commonInterface) Port() (int, error) {
	device, err := wg.Device()
	if err != nil {
		return 0, err
	}
	return device.ListenPort, nil
}

// Ping reports whether the interface is there and answers. It changes
// nothing.
func (wg *commonInterface) Ping() error {
	// wireguard-go keeps answering on its configuration socket after the
	// network interface was removed from under it, so asking it is not enough.
	if err := wg.checkLink(); err != nil {
		return fmt.Errorf("failed to ping wireguard: %w", err)
	}
	if _, err := wg.ListPeers(); err != nil {
		return fmt.Errorf("failed to ping wireguard: %w", err)
	}
	return nil
}

// configure applies one change to the interface, one at a time. A change is
// not always a single request: wgctrl sends a peer with more than 256 allowed
// IPs to the kernel in several, and only the first of them replaces what the
// peer had. Two changes to one peer at once could interleave there and leave
// it with a mix of both lists, or with the tail of one after it was removed.
func (wg *commonInterface) configure(cb func(*wgtypes.Config) error) error {
	next := wgtypes.Config{}
	if err := cb(&next); err != nil {
		return fmt.Errorf("failed to get next wireguard config: %w", err)
	}
	wg.configMu.Lock()
	defer wg.configMu.Unlock()
	return wg.client.ConfigureDevice(wg.Name(), next)
}
