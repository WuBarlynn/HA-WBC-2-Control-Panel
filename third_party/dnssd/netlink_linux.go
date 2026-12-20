package dnssd

import (
	"context"
	"net"
	"time"

	"github.com/brutella/dnssd/log"
	"github.com/vishvananda/netlink"
)

type multicastRejoiner interface {
	RejoinMulticast(...string)
}

func (r *responder) rejoinMulticast() {
	if re, ok := r.conn.(multicastRejoiner); ok {
		re.RejoinMulticast()
	}
}

// linkSubscribe subscribes to network interface updates (Ethernet cable is plugged in) via the netlink API.
// For simplicity reasons, all network interfaces are re-announced, when network interfaces change.
func (r *responder) linkSubscribe(ctx context.Context) {
	done := make(chan struct{})
	defer close(done)

	ch := make(chan netlink.LinkUpdate, 1)
	if err := netlink.LinkSubscribe(ch, done); err != nil {
		return
	}

	log.Debug.Println("waiting for link updates...")

	// Some platforms (e.g. OpenWrt netifd reloads during boot) clear multicast
	// group memberships when an interface is reconfigured. Re-join periodically
	// so mDNS keeps answering queries without restarting the process.
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.rejoinMulticast()
			}
		}
	}()

	for {
		select {
		case update := <-ch:
			// Re-join multicast groups on active interfaces after any link event;
			// this also recovers from a reconfiguration that cleared memberships.
			r.rejoinMulticast()

			iface, err := net.InterfaceByIndex(int(update.Index))
			if err != nil {
				log.Info.Println(err)
				continue
			}

			if isInterfaceUpAndRunning(iface) {
				log.Debug.Printf("interface %s is up", iface.Name)

				addrs, err := iface.Addrs()
				if err == nil {
					log.Debug.Printf("addrs %+v", addrs)
				}
			} else {
				log.Debug.Printf("interface %s is down", iface.Name)
			}

			log.Debug.Println("announcing services after link update")
			r.mutex.Lock()
			r.announce(services(r.managed))
			r.mutex.Unlock()
		case <-ctx.Done():
			return
		}
	}
}

func isInterfaceUpAndRunning(iface *net.Interface) bool {
	return iface.Flags&net.FlagUp == net.FlagUp && iface.Flags&net.FlagRunning == net.FlagRunning
}
