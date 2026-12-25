// Package probe: agentless erişilebilirlik kontrolleri. Merkezde ve dağıtım sunucusunda aynı kod çalışır.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/gosnmp/gosnmp"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type Check struct {
	ID        string `json:"id"`
	Host      string `json:"ip"`
	Type      string `json:"check_type"`
	Port      int    `json:"port"`
	Path      string `json:"path"`
	Community string `json:"community,omitempty"`
}

type Result struct {
	ID        string  `json:"id"`
	OK        bool    `json:"ok"`
	LatencyMS float64 `json:"latency_ms"`
	Error     string  `json:"error,omitempty"`
}

func Run(ctx context.Context, c Check) Result {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t := time.Now()
	var err error
	switch c.Type {
	case "tcp":
		var conn net.Conn
		if conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port))); err == nil {
			conn.Close()
		}
	case "http":
		err = httpCheck(ctx, c)
	case "snmp":
		err = snmpCheck(ctx, c)
	default:
		err = ping(ctx, c.Host)
	}
	r := Result{ID: c.ID, OK: err == nil, LatencyMS: float64(time.Since(t).Microseconds()) / 1000}
	if err != nil {
		r.Error = err.Error()
	}
	return r
}

var httpClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // yalnızca erişilebilirlik ölçülür, veri alınmaz

func httpCheck(ctx context.Context, c Check) error {
	scheme := "http"
	if c.Port == 443 || c.Port == 8443 {
		scheme = "https"
	}
	host := c.Host
	if c.Port != 0 {
		host = net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	}
	req, err := http.NewRequestWithContext(ctx, "GET", scheme+"://"+host+c.Path, nil)
	if err != nil {
		return err
	}
	r, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	r.Body.Close()
	if r.StatusCode >= 500 {
		return fmt.Errorf("HTTP %d", r.StatusCode)
	}
	return nil
}

func snmpCheck(ctx context.Context, c Check) error {
	port := uint16(161)
	if c.Port != 0 {
		port = uint16(c.Port)
	}
	g := &gosnmp.GoSNMP{Target: c.Host, Port: port, Community: c.Community, Version: gosnmp.Version2c, Timeout: 2 * time.Second, Retries: 1, Context: ctx, MaxOids: 10}
	if err := g.Connect(); err != nil {
		return err
	}
	defer g.Conn.Close()
	r, err := g.Get([]string{"1.3.6.1.2.1.1.3.0"}) // sysUpTime
	if err != nil {
		return err
	}
	if len(r.Variables) == 0 || r.Variables[0].Type == gosnmp.NoSuchObject {
		return errors.New("SNMP yanıtı boş")
	}
	return nil
}

var seq atomic.Uint32

// ping, ayrıcalık gerektirmeyen ICMP soketini, yoksa ham soketi kullanır.
func ping(ctx context.Context, host string) error {
	ip, err := net.ResolveIPAddr("ip4", host)
	if err != nil {
		return err
	}
	network, dst := "udp4", net.Addr(&net.UDPAddr{IP: ip.IP})
	c, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		if c, err = icmp.ListenPacket("ip4:icmp", "0.0.0.0"); err != nil {
			return errors.New("ICMP için yetki yok")
		}
		network, dst = "ip4", ip
	}
	_ = network
	defer c.Close()
	id, n := os.Getpid()&0xffff, int(seq.Add(1)&0xffff)
	b, err := (&icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: n, Data: []byte("lms-probe")}}).Marshal(nil)
	if err != nil {
		return err
	}
	dl, _ := ctx.Deadline()
	_ = c.SetDeadline(dl)
	if _, err := c.WriteTo(b, dst); err != nil {
		return err
	}
	buf := make([]byte, 1500)
	for {
		k, _, err := c.ReadFrom(buf)
		if err != nil {
			return errors.New("yanıt yok")
		}
		m, err := icmp.ParseMessage(1, buf[:k])
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		if e, ok := m.Body.(*icmp.Echo); ok && e.Seq == n {
			return nil
		}
	}
}
