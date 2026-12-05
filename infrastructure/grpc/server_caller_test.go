package grpc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"testing"

	g "github.com/onsi/gomega"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// TestCallerOf names the caller of a request by its address, and by the subject of its client
// certificate when it authenticated with one.
func TestCallerOf(t *testing.T) {
	g.RegisterTestingT(t)

	g.Expect(callerOf(context.Background())).To(g.Equal("unknown"))

	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.9"), Port: 50000}
	g.Expect(callerOf(peer.NewContext(context.Background(), &peer.Peer{Addr: addr}))).To(g.Equal("192.0.2.9:50000"))

	cert := &x509.Certificate{Subject: pkix.Name{CommonName: "brigade", Organization: []string{"liquidmetal"}}}
	withCert := &peer.Peer{Addr: addr, AuthInfo: credentials.TLSInfo{
		State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}},
	}}
	g.Expect(callerOf(peer.NewContext(context.Background(), withCert))).To(g.Equal("192.0.2.9:50000 CN=brigade,O=liquidmetal"))
}
