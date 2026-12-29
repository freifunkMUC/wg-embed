//go:build linux
// +build linux

package wgembed

import (
	"errors"
	"fmt"

	"github.com/sirupsen/logrus"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/wgctrl"
)

type kernelInterface struct {
	commonInterface
	// linkIndex identifies the device this created. The name alone does not:
	// once the device is removed from outside, anything can take it.
	linkIndex int
}

type netlinkWireguard struct {
	netlink.LinkAttrs
}

func newKernelInterface(opts Options) (WireGuardInterface, error) {
	attrs := netlink.NewLinkAttrs()
	attrs.Name = opts.InterfaceName
	attrs.MTU = device.DefaultMTU
	link := &netlinkWireguard{attrs}

	err := netlink.LinkAdd(link)
	if err != nil {
		return nil, fmt.Errorf("failed to create wireguard kernel device: %w", err)
	}

	client, err := wgctrl.New()
	if err != nil {
		// remove the device just created, or the next start fails on its name
		_ = netlink.LinkDel(link)
		return nil, fmt.Errorf("failed to create wg client: %w", err)
	}

	wg := &kernelInterface{
		linkIndex: link.Attrs().Index,
		commonInterface: commonInterface{
			client:       client,
			name:         opts.InterfaceName,
			manageRoutes: opts.ManageRoutes,
		},
	}

	return wg, nil
}

// Close will stop and clean up both the wireguard
// interface and userspace configuration api
func (wg *kernelInterface) Close() error {
	wg.closeOnce.Do(func() { wg.closeErr = wg.close() })
	return wg.closeErr
}

func (wg *kernelInterface) close() error {
	// the client is closed whatever happens to the device
	firstErr := wg.removeLink()
	if err := wg.client.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// removeLink removes the device this created, and only that one. A device
// that is gone already needs no removing, and one that carries the name but
// is not ours - ours was removed and the name taken again - is left alone.
func (wg *kernelInterface) removeLink() error {
	link, err := netlink.LinkByName(wg.Name())
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return nil
		}
		return err
	}
	if link.Attrs().Index != wg.linkIndex || link.Type() != "wireguard" {
		logrus.Warnf("not removing %s: it is not the interface this created any more", wg.Name())
		return nil
	}

	var firstErr error
	if err := netlink.LinkSetDown(link); err != nil {
		firstErr = err
		// Keep trying
	}
	if err := netlink.LinkDel(link); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func (wglink *netlinkWireguard) Attrs() *netlink.LinkAttrs {
	return &wglink.LinkAttrs
}

func (wglink *netlinkWireguard) Type() string {
	return "wireguard"
}
