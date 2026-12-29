package wgembed

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// the keys of the files in testdata
const (
	testPrivateKey = "wPNV/LaCgF5yx7bAotuxaaQ6jxsy1H7zs8LuNYzOXHQ="
	testPeerKey    = "gysKSkCS/VeAyHIAVtf8B/sbQnEd5FYogtj7kO4d4zY="
	testPeerKey2   = "bcEwHLic4PW9O3qECsbUWuD4PeU3NfRl5Cmiz+e/p3o="
)

func readConfigText(t *testing.T, content string) (*ConfigFile, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wg.conf")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return ReadConfig(path)
}

func TestReadConfig(t *testing.T) {
	type args struct {
		path string
	}
	tests := []struct {
		name    string
		args    args
		want    *ConfigFile
		wantErr bool
	}{
		{
			"dual-stack config file",
			args{"testdata/dualstack.conf"},
			&ConfigFile{
				Interface: IfaceConfig{
					PrivateKey: "wPNV/LaCgF5yx7bAotuxaaQ6jxsy1H7zs8LuNYzOXHQ=",
					Address:    []string{"10.44.0.1/24", "fd48:4c4:7aa9::1/64"},
					DNS:        []string{},
				},
				Peers: []PeerConfig{
					{PublicKey: "gysKSkCS/VeAyHIAVtf8B/sbQnEd5FYogtj7kO4d4zY=", AllowedIPs: []string{"10.44.0.2/32", "fd48:4c4:7aa9::2/128"}},
					{PublicKey: "bcEwHLic4PW9O3qECsbUWuD4PeU3NfRl5Cmiz+e/p3o=", AllowedIPs: []string{"10.44.0.3/32", "fd48:4c4:7aa9::3/128"}},
				},
				wgconfig: nil,
			},
			false,
		},
		{
			"IPv4-only config file",
			args{"testdata/ipv4-only.conf"},
			&ConfigFile{
				Interface: IfaceConfig{
					PrivateKey: "wPNV/LaCgF5yx7bAotuxaaQ6jxsy1H7zs8LuNYzOXHQ=",
					Address:    []string{"10.44.0.1/24"},
					DNS:        []string{},
				},
				Peers:    []PeerConfig{{PublicKey: "gysKSkCS/VeAyHIAVtf8B/sbQnEd5FYogtj7kO4d4zY=", AllowedIPs: []string{"10.44.0.2/32"}}},
				wgconfig: nil,
			},
			false,
		},
		{
			"IPv6-only config file",
			args{"testdata/ipv6-only.conf"},
			&ConfigFile{
				Interface: IfaceConfig{
					PrivateKey: "wPNV/LaCgF5yx7bAotuxaaQ6jxsy1H7zs8LuNYzOXHQ=",
					Address:    []string{"fd48:4c4:7aa9::1/64"},
					DNS:        []string{},
				},
				Peers:    []PeerConfig{{PublicKey: "gysKSkCS/VeAyHIAVtf8B/sbQnEd5FYogtj7kO4d4zY=", AllowedIPs: []string{"fd48:4c4:7aa9::2/128"}}},
				wgconfig: nil,
			},
			false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.want.load(); err != nil {
				t.Errorf("wanted ConfigFile not valid")
			}

			got, err := ReadConfig(tt.args.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("ReadConfig() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Error("ReadConfig() result does not match wanted config")
			}
		})
	}
}

// What a configuration says about a peer's networks must mean the same as
// what AddPeer makes of it, and an error has to say which peer it is about.
func TestConfigAllowedIPs(t *testing.T) {
	peer := testKey(t).PublicKey().String()
	config := &ConfigFile{
		Interface: IfaceConfig{PrivateKey: testKey(t).String()},
		Peers:     []PeerConfig{{PublicKey: peer, AllowedIPs: []string{"::ffff:10.44.0.2/128", "fd48:4c4:7aa9::2/128"}}},
	}
	wgconfig, err := config.Config()
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	got := []string{}
	for _, allowed := range wgconfig.Peers[0].AllowedIPs {
		got = append(got, allowed.String())
	}
	if want := []string{"10.44.0.2/32", "fd48:4c4:7aa9::2/128"}; !reflect.DeepEqual(got, want) {
		t.Errorf("allowed IPs = %v, want %v", got, want)
	}

	bad := &ConfigFile{
		Interface: IfaceConfig{PrivateKey: testKey(t).String()},
		Peers:     []PeerConfig{{PublicKey: peer, AllowedIPs: []string{"10.44.0.2"}}},
	}
	_, err = bad.Config()
	if err == nil {
		t.Fatal("an allowed IP without a mask was accepted")
	}
	if !strings.Contains(err.Error(), peer) || !strings.Contains(err.Error(), "10.44.0.2") {
		t.Errorf("the error names neither the peer nor the value: %v", err)
	}
}

// A server whose peers are added later has a file without any: it used to be
// refused with "section "Peer" does not exist".
func TestReadConfigWithoutPeers(t *testing.T) {
	config, err := readConfigText(t, "[Interface]\nPrivateKey = "+testPrivateKey+"\nAddress = 10.44.0.1/24\nListenPort = 51820\n")
	if err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	if len(config.Peers) != 0 || *config.Interface.ListenPort != 51820 {
		t.Errorf("peers = %v, listen port = %d", config.Peers, *config.Interface.ListenPort)
	}
	wgconfig, err := config.Config()
	if err != nil || len(wgconfig.Peers) != 0 {
		t.Errorf("Config: %d peers, %v", len(wgconfig.Peers), err)
	}
}

// wg reads section and key names in any case. Here a [peer] was dropped
// without a word, and a lower case privatekey ended in "incorrect key size".
func TestReadConfigTakesNamesInAnyCase(t *testing.T) {
	config, err := readConfigText(t, "[interface]\nprivatekey = "+testPrivateKey+"\nADDRESS = 10.44.0.1/24\nlistenport = 51820\nmtu = 1380\n"+
		"[PEER]\npublickey = "+testPeerKey+"\nallowedips = 10.44.0.2/32\nENDPOINT = 192.0.2.1:51820\n"+
		"[Peer]\nPublicKey = "+testPeerKey2+"\nAllowedIPs = 10.44.0.3/32\n")
	if err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	if config.Interface.PrivateKey != testPrivateKey ||
		!reflect.DeepEqual(config.Interface.Address, []string{"10.44.0.1/24"}) ||
		config.Interface.ListenPort == nil || *config.Interface.ListenPort != 51820 ||
		config.Interface.MTU == nil || *config.Interface.MTU != 1380 {
		t.Errorf("interface read as address %v, port %v, mtu %v", config.Interface.Address, config.Interface.ListenPort, config.Interface.MTU)
	}
	if len(config.Peers) != 2 {
		t.Fatalf("%d peers, want 2", len(config.Peers))
	}
	first := config.Peers[0]
	if first.PublicKey != testPeerKey || !reflect.DeepEqual(first.AllowedIPs, []string{"10.44.0.2/32"}) ||
		first.Endpoint == nil || *first.Endpoint != "192.0.2.1:51820" {
		t.Errorf("first peer read as %v, endpoint %v", first.AllowedIPs, first.Endpoint)
	}
}

// A key that holds a list may be repeated, and the lines add up, as they do
// for wg and wg-quick. Only the last line used to count.
func TestReadConfigAddsUpRepeatedLines(t *testing.T) {
	config, err := readConfigText(t, "[Interface]\nPrivateKey = "+testPrivateKey+"\nAddress = 10.44.0.1/24\nAddress = fd48:4c4:7aa9::1/64, 10.45.0.1/24\n"+
		"DNS = 192.0.2.53\nDNS = 2001:db8::53\nListenPort = 1\nListenPort = 51820\n"+
		"[Peer]\nPublicKey = "+testPeerKey+"\nAllowedIPs = 10.44.0.2/32\nAllowedIPs = 192.168.7.0/24,fd48:4c4:7aa9::2/128\n")
	if err != nil {
		t.Fatalf("ReadConfig: %v", err)
	}
	if want := []string{"10.44.0.1/24", "fd48:4c4:7aa9::1/64", "10.45.0.1/24"}; !reflect.DeepEqual(config.Interface.Address, want) {
		t.Errorf("addresses = %v, want %v", config.Interface.Address, want)
	}
	if want := []string{"192.0.2.53", "2001:db8::53"}; !reflect.DeepEqual(config.Interface.DNS, want) {
		t.Errorf("dns = %v, want %v", config.Interface.DNS, want)
	}
	if want := []string{"10.44.0.2/32", "192.168.7.0/24", "fd48:4c4:7aa9::2/128"}; !reflect.DeepEqual(config.Peers[0].AllowedIPs, want) {
		t.Errorf("allowed IPs = %v, want %v", config.Peers[0].AllowedIPs, want)
	}
	// a key that holds one value: the last line wins
	if *config.Interface.ListenPort != 51820 {
		t.Errorf("listen port = %d, want that of the last line", *config.Interface.ListenPort)
	}
	wgconfig, err := config.Config()
	if err != nil {
		t.Fatalf("Config: %v", err)
	}
	if got := len(wgconfig.Peers[0].AllowedIPs); got != 3 {
		t.Errorf("Config has %d allowed IPs for the peer, want 3", got)
	}
}

// A port or an MTU that is no number was left unset - the interface then
// listened on a random port - and one out of range was handed on: 70000
// became port 4464 in the kernel.
func TestReadConfigRefusesABadPortOrMTU(t *testing.T) {
	for _, line := range []string{
		"ListenPort = 5182O", "ListenPort =", "ListenPort = 51820 51821", "ListenPort = 70000", "ListenPort = -1",
		"MTU = big", "MTU =", "MTU = 0", "MTU = -1", "MTU = 70000",
	} {
		if _, err := readConfigText(t, "[Interface]\nPrivateKey = "+testPrivateKey+"\n"+line+"\n"); err == nil {
			t.Errorf("%q was accepted", line)
		} else if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(strings.SplitN(line, " ", 2)[0])) &&
			!strings.Contains(err.Error(), "listen port") {
			t.Errorf("%q: the error does not say what is wrong: %v", line, err)
		}
	}
	for _, line := range []string{"ListenPort = 0", "ListenPort = 65535", "MTU = 1280", "MTU = 9000"} {
		if _, err := readConfigText(t, "[Interface]\nPrivateKey = "+testPrivateKey+"\n"+line+"\n"); err != nil {
			t.Errorf("%q was refused: %v", line, err)
		}
	}

	// and the same for a configuration that was not read from a file
	port := 70000
	if _, err := (&ConfigFile{Interface: IfaceConfig{PrivateKey: testPrivateKey, ListenPort: &port}}).Config(); err == nil {
		t.Error("Config accepted the listen port 70000")
	}
}

// A file that does not parse has the private key somewhere, and the parser
// quotes the line it stumbled over. No error may carry the key.
func TestReadConfigErrorsDoNotQuoteAKey(t *testing.T) {
	bare := strings.TrimRight(testPrivateKey, "=")
	peer := "[Peer]\nPublicKey = " + testPeerKey + "\n"
	for name, content := range map[string]string{
		"key line without delimiter":    "[Interface]\nPrivateKey " + bare + "\n",
		"key alone on a line":           "[Interface]\nPrivateKey =\n" + bare + "\n",
		"open quote before the name":    "[Interface]\n\"PrivateKey = " + testPrivateKey + "\n",
		"open quote in the value":       "[Interface]\nPrivateKey = \"" + testPrivateKey + "\n",
		"triple quote in the value":     "[Interface]\nPrivateKey = \"\"\"" + testPrivateKey + "\n",
		"backtick in the value":         "[Interface]\nPrivateKey = `" + testPrivateKey + "\n",
		"key before any section":        bare + "\n[Interface]\n",
		"unclosed section":              "[Interface\nPrivateKey = " + testPrivateKey + "\n",
		"key as port":                   "[Interface]\nPrivateKey = " + testPrivateKey + "\nListenPort = " + testPrivateKey + "\n",
		"key as mtu":                    "[Interface]\nPrivateKey = " + testPrivateKey + "\nMTU = " + testPrivateKey + "\n",
		"key as allowed ip":             "[Interface]\nPrivateKey = " + testPrivateKey + "\n" + peer + "AllowedIPs = " + testPrivateKey + "\n",
		"key among allowed ips":         "[Interface]\nPrivateKey = " + testPrivateKey + "\n" + peer + "AllowedIPs = 10.0.0.2/32, " + testPrivateKey + "/32\n",
		"key as endpoint":               "[Interface]\nPrivateKey = " + testPrivateKey + "\n" + peer + "Endpoint = " + testPrivateKey + "\n",
		"key twice as long":             "[Interface]\nPrivateKey = " + testPrivateKey + testPrivateKey + "\n",
		"key with a bad character":      "[Interface]\nPrivateKey = !" + testPrivateKey[1:] + "\n",
		"key as public key":             "[Interface]\nPrivateKey = " + testPrivateKey + "\n[Peer]\nPublicKey = x" + testPrivateKey + "\n",
		"private key in a peer section": "[Interface]\n[Peer]\nPrivateKey " + bare + "\n",
	} {
		_, err := readConfigText(t, content)
		if err == nil {
			t.Errorf("%s: read without an error", name)
			continue
		}
		if strings.Contains(err.Error(), bare) || strings.Contains(err.Error(), bare[:24]) {
			t.Errorf("%s: the error quotes the key: %s", name, strings.ReplaceAll(err.Error(), bare, "<the key>"))
		}
	}
}

// What was read right before still is.
func TestReadConfigSyntax(t *testing.T) {
	iface := "[Interface]\nPrivateKey = " + testPrivateKey + "\nAddress = 10.44.0.1/24, fd48:4c4:7aa9::1/64\n"
	peer := "[Peer]\nPublicKey = " + testPeerKey + "\nAllowedIPs = 10.44.0.2/32\n"
	for name, content := range map[string]string{
		"plain":                    iface + peer,
		"comments":                 "# one\n[Interface] # two\nPrivateKey = " + testPrivateKey + " # three\nAddress = 10.44.0.1/24, fd48:4c4:7aa9::1/64 # four\n" + peer,
		"no spaces":                "[Interface]\nPrivateKey=" + testPrivateKey + "\nAddress=10.44.0.1/24,fd48:4c4:7aa9::1/64\n" + peer,
		"tabs and trailing spaces": "\t[Interface]  \n\tPrivateKey\t=\t" + testPrivateKey + "  \t\n  Address =   10.44.0.1/24 ,\tfd48:4c4:7aa9::1/64  \n" + peer,
		"windows line ends":        strings.ReplaceAll(iface+peer, "\n", "\r\n"),
		"byte order mark":          "\xef\xbb\xbf" + iface + peer,
		"no final newline":         strings.TrimSuffix(iface+peer, "\n"),
		"peer first":               peer + iface,
		"unknown keys":             iface + "FwMark = 51\nTable = off\nPostUp = true\n" + peer + "PersistentKeepalive = 25\n",
		"trailing comma":           "[Interface]\nPrivateKey = " + testPrivateKey + "\nAddress = 10.44.0.1/24, fd48:4c4:7aa9::1/64,\n" + peer,
		"two interface sections":   "[Interface]\nPrivateKey = " + testPrivateKey + "\nAddress = 10.44.0.1/24\n[Interface]\nAddress = fd48:4c4:7aa9::1/64\n" + peer,
	} {
		config, err := readConfigText(t, content)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if config.Interface.PrivateKey != testPrivateKey ||
			!reflect.DeepEqual(config.Interface.Address, []string{"10.44.0.1/24", "fd48:4c4:7aa9::1/64"}) ||
			len(config.Peers) != 1 || config.Peers[0].PublicKey != testPeerKey ||
			!reflect.DeepEqual(config.Peers[0].AllowedIPs, []string{"10.44.0.2/32"}) || config.Peers[0].Endpoint != nil {
			t.Errorf("%s: read as addresses %v, peers %v", name, config.Interface.Address, config.Peers)
		}
	}
}
