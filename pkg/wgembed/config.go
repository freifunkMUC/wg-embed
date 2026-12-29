package wgembed

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"gopkg.in/ini.v1"
)

// The kernel takes any MTU for a WireGuard interface, 0 included, with which
// the tunnel carries nothing; no IP packet is larger than maxMTU.
const (
	minMTU = 1
	maxMTU = 65535
)

// redactedValue stands in for the private key wherever a configuration is
// rendered as text.
const redactedValue = "<redacted>"

type ConfigFile struct {
	Interface IfaceConfig
	Peers     []PeerConfig    `ini:"Peer,nonunique"`
	wgconfig  *wgtypes.Config `ini:"-"`
}

type IfaceConfig struct {
	PrivateKey string
	Address    []string
	ListenPort *int
	DNS        []string
	MTU        *int
}

type PeerConfig struct {
	PublicKey  string
	AllowedIPs []string
	Endpoint   *string
}

func ReadConfig(path string) (*ConfigFile, error) {

	opts := &ConfigFile{
		Interface: IfaceConfig{
			DNS: []string{},
		},
		Peers: []PeerConfig{},
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read wireguard config file: %w", err)
	}
	defer func() { _ = file.Close() }()

	// The file holds a private key. Checking the handle rather than the path
	// describes the file that is actually being read.
	if info, err := file.Stat(); err == nil && readableByOthers(info) {
		logrus.Warnf("%s is readable by other users (mode %04o) although it holds the private key - chmod 600 it",
			path, info.Mode().Perm())
	}

	bytes, err := io.ReadAll(file)
	if err != nil {
		return nil, fmt.Errorf("failed to read wireguard config file: %w", err)
	}

	if err := opts.parse(bytes); err != nil {
		return nil, err
	}

	if err := opts.load(); err != nil {
		return nil, err
	}

	return opts, nil
}

// parse reads a wg-quick style file. Like wg, it takes section and key names
// in any case, lets a key that may hold a list be repeated - the lines add up
// - and reads a file that has no peers yet.
func (c *ConfigFile) parse(config []byte) error {
	opt := ini.LoadOptions{AllowNonUniqueSections: true, Insensitive: true, AllowShadows: true}
	f, err := ini.LoadSources(opt, config)
	if err != nil {
		// the parser quotes the line it stumbled over, which may be the one
		// with the private key
		return fmt.Errorf("failed to read wireguard config file: %s", redactKeys(err.Error()))
	}

	// more than one [Interface] section is read like one, as wg does
	interfaces, _ := f.SectionsByName("Interface")
	for _, section := range interfaces {
		if value, ok := lastValue(section, "PrivateKey"); ok {
			c.Interface.PrivateKey = value
		}
		c.Interface.Address = append(c.Interface.Address, listValues(section, "Address")...)
		c.Interface.DNS = append(c.Interface.DNS, listValues(section, "DNS")...)
		if c.Interface.ListenPort, err = numberValue(section, "ListenPort", c.Interface.ListenPort); err != nil {
			return err
		}
		if c.Interface.MTU, err = numberValue(section, "MTU", c.Interface.MTU); err != nil {
			return err
		}
	}

	peers, _ := f.SectionsByName("Peer")
	for _, section := range peers {
		peer := PeerConfig{AllowedIPs: listValues(section, "AllowedIPs")}
		peer.PublicKey, _ = lastValue(section, "PublicKey")
		if value, ok := lastValue(section, "Endpoint"); ok {
			peer.Endpoint = &value
		}
		c.Peers = append(c.Peers, peer)
	}

	return nil
}

// lastValue returns what the last line with this key says.
func lastValue(section *ini.Section, name string) (string, bool) {
	key, err := section.GetKey(name)
	if err != nil {
		return "", false
	}
	if values := key.ValueWithShadows(); len(values) > 0 {
		return values[len(values)-1], true
	}
	return "", true
}

// listValues returns the comma separated entries of all lines with this key.
func listValues(section *ini.Section, name string) []string {
	key, err := section.GetKey(name)
	if err != nil {
		return nil
	}
	var entries []string
	for _, line := range key.ValueWithShadows() {
		for _, entry := range strings.Split(line, ",") {
			if entry = strings.TrimSpace(entry); entry != "" {
				entries = append(entries, entry)
			}
		}
	}
	return entries
}

// numberValue returns the number the key holds, or current if the section
// does not have the key. Anything but a number is an error: left unset, the
// interface would silently listen on a port of its own choosing.
func numberValue(section *ini.Section, name string, current *int) (*int, error) {
	value, ok := lastValue(section, name)
	if !ok {
		return current, nil
	}
	number, err := strconv.Atoi(value)
	if err != nil {
		return nil, fmt.Errorf("bad %s %q: not a number", name, redactKeys(value))
	}
	return &number, nil
}

// keyLike matches what could be a WireGuard key, or most of one.
var keyLike = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)

// redactKeys removes everything that looks like a key from a text that is on
// its way into an error. A file that does not parse may have the private key
// anywhere - on a line of its own, after the wrong name, inside a quote.
func redactKeys(text string) string {
	return keyLike.ReplaceAllString(text, redactedValue)
}

func (c *ConfigFile) load() error {
	// wgctrl hands the port over as 16 bits: 70000 became 4464 without a word
	if port := c.Interface.ListenPort; port != nil && (*port < 0 || *port > 65535) {
		return fmt.Errorf("bad listen port %d: not between 0 and 65535", *port)
	}
	if mtu := c.Interface.MTU; mtu != nil && (*mtu < minMTU || *mtu > maxMTU) {
		return fmt.Errorf("bad mtu %d: not between %d and %d", *mtu, minMTU, maxMTU)
	}

	privateKey, err := wgtypes.ParseKey(c.Interface.PrivateKey)
	if err != nil {
		return fmt.Errorf("bad private key: %w", err)
	}

	peers := make([]wgtypes.PeerConfig, 0, len(c.Peers))
	for _, peer := range c.Peers {
		key, err := wgtypes.ParseKey(peer.PublicKey)
		if err != nil {
			return fmt.Errorf("bad public key of a peer: %w", err)
		}

		allowedIPs := make([]net.IPNet, 0, len(peer.AllowedIPs))
		for _, ip := range peer.AllowedIPs {
			ipnet, err := parseAllowedIP(ip)
			if err != nil {
				return fmt.Errorf("bad allowed ip %q of peer %s", redactKeys(ip), peer.PublicKey)
			}
			allowedIPs = append(allowedIPs, ipnet)
		}

		var endpoint *net.UDPAddr
		if peer.Endpoint != nil {
			udpaddr, err := net.ResolveUDPAddr("udp", *peer.Endpoint)
			if err != nil {
				return fmt.Errorf("failed to parse endpoint address of peer %s: %s", peer.PublicKey, redactKeys(err.Error()))
			}
			endpoint = udpaddr
		}

		peers = append(peers, wgtypes.PeerConfig{
			PublicKey:  key,
			AllowedIPs: allowedIPs,
			Endpoint:   endpoint,
		})
	}

	c.wgconfig = &wgtypes.Config{
		PrivateKey: &privateKey,
		ListenPort: c.Interface.ListenPort,
		Peers:      peers,
	}

	return nil
}

func (c *ConfigFile) Config() (*wgtypes.Config, error) {
	if c.wgconfig == nil {
		if err := c.load(); err != nil {
			return nil, err
		}
	}
	return c.wgconfig, nil
}

// String renders the configuration the way a wg-quick file looks, with the
// private key left out: this is what ends up in a log line or a %v, and the
// key has no business being there. It used to write into a nil *ini.File,
// which panicked before it could get that far.
//
// The receiver is a value so that this also covers a ConfigFile that is not
// printed through a pointer.
func (c ConfigFile) String() string {
	redacted := c
	if redacted.Interface.PrivateKey != "" {
		redacted.Interface.PrivateKey = redactedValue
	}

	f := ini.Empty(ini.LoadOptions{AllowNonUniqueSections: true})
	if err := ini.ReflectFrom(f, &redacted); err != nil {
		return fmt.Sprintf("<wireguard config that cannot be rendered: %v>", err)
	}

	var out strings.Builder
	if _, err := f.WriteTo(&out); err != nil {
		return fmt.Sprintf("<wireguard config that cannot be rendered: %v>", err)
	}
	return out.String()
}

// GoString is what %#v prints: the fields, with the private key left out.
func (c ConfigFile) GoString() string {
	type fields ConfigFile
	return fmt.Sprintf("%#v", fields(c))
}

// Format prints an interface configuration with every verb the way fmt
// would, with the private key left out. Without it, printing the Interface
// field of a ConfigFile - or any struct that holds one - printed the key.
func (c IfaceConfig) Format(state fmt.State, verb rune) {
	type fields IfaceConfig
	_, _ = fmt.Fprintf(state, fmt.FormatString(state, verb), fields(c.redacted()))
}

// MarshalJSON leaves the private key out as well: JSON is what ends up in
// structured logs and in API answers. Whoever needs to store the key reads
// the PrivateKey field.
func (c IfaceConfig) MarshalJSON() ([]byte, error) {
	type fields IfaceConfig
	return json.Marshal(fields(c.redacted()))
}

func (c IfaceConfig) redacted() IfaceConfig {
	if c.PrivateKey != "" {
		c.PrivateKey = redactedValue
	}
	return c
}
