package rfc6052

import (
	"net/netip"
	"testing"

	"github.com/venus-8/circle6/internal/testnet"
)

func TestMain(m *testing.M) { testnet.Main(m) }

func TestIsGlobalIPv4(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "192.0.2.33": false, "1.1.1.1": true,
		"10.0.0.1": false, "172.16.5.5": false, "172.32.0.1": true, "192.168.1.1": false,
		"127.0.0.1": false, "169.254.1.1": false, "100.64.0.1": false, "0.0.0.0": false,
		"198.18.0.1": false, "198.51.100.1": false, "203.0.113.1": false, "224.0.0.1": false,
		"255.255.255.255": false, "192.0.0.170": false, "93.184.216.34": true,
	} {
		if got := IsGlobalIPv4(netip.MustParseAddr(ip)); got != want {
			t.Errorf("IsGlobalIPv4(%s) = %v, want %v", ip, got, want)
		}
	}
}
