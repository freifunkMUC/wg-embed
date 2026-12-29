package wgembed

import (
	"errors"
	"fmt"
	"net"
	"sync"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// ErrInterfaceExists is returned by NewWithOpts when a network interface with
// the requested name already exists. It is typically left over from a previous
// run that was killed before it could remove its interface.
var ErrInterfaceExists = errors.New("network interface already exists")

// ErrUnsupportedPlatform is returned by New and NewWithOpts on a platform this
// package has no interface implementation for. Callers get it instead of an
// interface that would panic the moment they used it.
var ErrUnsupportedPlatform = errors.New("wg-embed does not support this platform")

// WireGuardInterface is what New and NewWithOpts return. Once LoadConfig has
// returned, the other methods are safe to call from several goroutines.
type WireGuardInterface interface {
	// LoadConfig configures the interface, sets its addresses and brings it
	// up. Call it once; when it fails, Close the interface.
	LoadConfig(config *ConfigFile) error
	// AddPeer adds a peer or brings an existing one in line with the
	// arguments: the allowed IPs are replaced by addressCIDR, and an empty
	// presharedKey removes the key the peer has.
	AddPeer(publicKey string, presharedKey string, addressCIDR []string) error
	ListPeers() ([]wgtypes.Peer, error)
	// RemovePeer removes a peer. A peer the interface does not have is not
	// an error.
	RemovePeer(publicKey string) error
	PublicKey() (string, error)
	// Close removes the interface. Calling it again does nothing.
	Close() error
	// Ping reports whether the interface is there and answers.
	Ping() error
}

// Options contains configuration options for the interface
type Options struct {
	// InterfaceName will be the name of the network interface, this is required
	InterfaceName string
	// AllowKernelModule enables the usage of the WireGuard kernel module.
	// Falls back to userspace if creation fails. No effect on Windows or Darwin
	AllowKernelModule bool
	// ManageRoutes keeps the kernel routing table in line with what the peers
	// are allowed to send: every network in a peer's allowed IPs that the
	// interface's own addresses do not already reach gets a route to this
	// interface, the way wg-quick's "Table = auto" does it. Without it a peer
	// may be allowed to use a network the kernel never sends anything to.
	//
	// Only the routes it added itself are ever removed again, so a route set
	// up by hand or by a lifecycle command stays. A default route is never
	// added: on a server that would send its own traffic into the tunnel.
	// That is 0.0.0.0/0 and ::/0 only - every other network is routed as it
	// is allowed, however large, so allowed IPs that come from users need
	// checking by the caller.
	//
	// Linux only; elsewhere it does nothing.
	ManageRoutes bool
}

// New creates a wireguard interface and starts the userspace
// wireguard configuration api
func New(interfaceName string) (WireGuardInterface, error) {
	return newUserspaceInterface(Options{InterfaceName: interfaceName})
}

// commonInterface holds fields that are common across all wgctrl-controlled implementations
type commonInterface struct {
	name   string
	client *wgctrl.Client
	config *ConfigFile

	// startDevice is set by an implementation that has to start something
	// of its own once the link is up, and can say why that failed.
	startDevice func() error

	// configMu serializes the changes to the interface, see configure.
	configMu sync.Mutex

	// manageRoutes is Options.ManageRoutes; routes holds the networks this
	// interface has a route for, so that only those are removed again. The
	// interface is created fresh on every start - its routes go with it - so
	// remembering them in the process is enough.
	manageRoutes bool
	routesMu     sync.Mutex
	routes       map[string]bool
	// routesElsewhere holds the networks another interface has a route for,
	// so that this is said once and not on every sync.
	routesElsewhere map[string]bool
	// routesIncomplete says that the last sync did not get through, so the
	// next change has to sync whatever it is about; routeSyncs counts them.
	routesIncomplete bool
	routeSyncs       int

	closeOnce sync.Once
	closeErr  error
}

// LoadConfigFile reads the given wireguard config file
// and configures the interface
func (wg *commonInterface) LoadConfigFile(path string) error {
	config, err := ReadConfig(path)
	if err != nil {
		return fmt.Errorf("failed to load config file: %w", err)
	}
	return wg.LoadConfig(config)
}

// LoadConfig takes the given wireguard config object and configures the
// interface: key, port and peers, then the addresses, then it brings the
// interface up and routes the networks of the peers. It is meant to be called
// once - a second call fails on the addresses that are already set - and when
// it fails, what it had done by then stays until Close.
func (wg *commonInterface) LoadConfig(config *ConfigFile) error {
	c, err := config.Config()
	if err != nil {
		return fmt.Errorf("invalid wireguard config: %w", err)
	}

	if err := checkMTU(config); err != nil {
		return err
	}

	wg.config = config

	if err := wg.configure(func(next *wgtypes.Config) error {
		*next = *c
		return nil
	}); err != nil {
		return fmt.Errorf("failed to configure wireguard: %w", err)
	}

	for _, addr := range config.Interface.Address {
		if err := wg.setIP(addr); err != nil {
			return fmt.Errorf("failed to set interface ip address: %w", err)
		}
	}

	if err := wg.Up(); err != nil {
		return fmt.Errorf("failed to bring interface up: %w", err)
	}

	if err := wg.checkListenPort(config); err != nil {
		return err
	}

	// A config file may bring peers of its own along with it.
	if err := wg.syncRoutes(); err != nil {
		return fmt.Errorf("failed to set up the routes of the peers: %w", err)
	}

	return nil
}

// minIPv6MTU is the smallest MTU IPv6 works with (RFC 8200).
const minIPv6MTU = 1280

// checkMTU refuses an MTU that IPv6 cannot work with for an interface that
// has an IPv6 address. The kernel does not refuse it: it takes the MTU and
// drops the IPv6 addresses again, and the interface comes up without them.
func checkMTU(config *ConfigFile) error {
	if config.Interface.MTU == nil || *config.Interface.MTU >= minIPv6MTU {
		return nil
	}
	for _, address := range config.Interface.Address {
		ip, _, err := net.ParseCIDR(address)
		if err != nil {
			// reported where the address is set
			continue
		}
		if ip.To4() == nil {
			return fmt.Errorf("an mtu of %d is too small for the IPv6 address %s: IPv6 needs at least %d",
				*config.Interface.MTU, address, minIPv6MTU)
		}
	}
	return nil
}

// checkListenPort makes sure the interface listens where the configuration
// says. The kernel refuses to bring up an interface whose port is taken.
// wireguard-go binds on its own once it sees the link come up and only logs a
// failure - and at the next event it comes up on a port of its choosing, so
// the interface looked fine and no client could reach it.
func (wg *commonInterface) checkListenPort(config *ConfigFile) error {
	if wg.startDevice != nil {
		if err := wg.startDevice(); err != nil {
			return fmt.Errorf("failed to start the wireguard device: %w", err)
		}
	}
	if config.Interface.ListenPort == nil || *config.Interface.ListenPort == 0 {
		return nil
	}
	device, err := wg.Device()
	if err != nil {
		return fmt.Errorf("failed to read the listen port back: %w", err)
	}
	if device.ListenPort != *config.Interface.ListenPort {
		return fmt.Errorf("the interface listens on port %d instead of the configured %d, which is probably in use",
			device.ListenPort, *config.Interface.ListenPort)
	}
	return nil
}

// Config returns the loaded wireguard config file
// can return nil if no config has been loaded
func (wg *commonInterface) Config() *ConfigFile {
	return wg.config
}

// Device returns the wgtypes Device, this type contains
// runtime information about the wireguard interface
func (wg *commonInterface) Device() (*wgtypes.Device, error) {
	return wg.client.Device(wg.Name())
}

// Name returns the real wireguard interface name e.g. wg0
func (wg *commonInterface) Name() string {
	return wg.name
}
