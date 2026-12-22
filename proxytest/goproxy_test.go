/*
	Copyright NetFoundry Inc.

	Licensed under the Apache License, Version 2.0 (the "License");
	you may not use this file except in compliance with the License.
	You may obtain a copy of the License at

	https://www.apache.org/licenses/LICENSE-2.0

	Unless required by applicable law or agreed to in writing, software
	distributed under the License is distributed on an "AS IS" BASIS,
	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
	See the License for the specific language governing permissions and
	limitations under the License.
*/

package proxytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/elazarl/goproxy"
	"github.com/elazarl/goproxy/ext/auth"
	"github.com/openziti/identity"
	"github.com/openziti/transport/v2"
	"github.com/openziti/transport/v2/proxies"
	"github.com/openziti/transport/v2/tls"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/proxy"
)

// These tests check what the fake proxies in transport's own tests take on trust: the request a real
// proxy accepts, the response it sends back, and where it looks for credentials. The fakes stay the
// way to produce proxy misbehaviour on cue.

const ioLimit = 5 * time.Second

// testProxy is a running goproxy and the CONNECT targets it has been asked for.
type testProxy struct {
	addr    string
	lock    sync.Mutex
	targets []string
}

func (self *testProxy) recordTarget(target string) {
	self.lock.Lock()
	defer self.lock.Unlock()
	self.targets = append(self.targets, target)
}

// requireTunnelled requires that a CONNECT for target reached the proxy, since the targets are also
// reachable directly and would answer a dial that bypassed it.
func (self *testProxy) requireTunnelled(t *testing.T, target string) {
	self.lock.Lock()
	defer self.lock.Unlock()
	require.Contains(t, self.targets, target, "the dial didn't go through the proxy")
}

// startGoproxy runs goproxy on a loopback port. configure, if not nil, adds handlers before it starts
// serving.
func startGoproxy(t *testing.T, configure func(server *goproxy.ProxyHttpServer)) *testProxy {
	result := &testProxy{}

	server := goproxy.NewProxyHttpServer()
	server.Logger = log.New(io.Discard, "", 0)

	// NewProxyHttpServer forwards CONNECTs to $HTTPS_PROXY, ignoring $NO_PROXY; nil dials the target.
	server.ConnectDial = nil

	// Registered first, so it sees every CONNECT. A nil action lets goproxy go on to its other handlers.
	server.OnRequest().HandleConnectFunc(func(host string, _ *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		result.recordTarget(host)
		return nil, host
	})
	if configure != nil {
		configure(server)
	}

	srv := httptest.NewServer(server)
	t.Cleanup(srv.Close)
	result.addr = srv.Listener.Addr().String()
	return result
}

// startTarget runs a loopback server for a proxy to tunnel to, handing each connection to handle.
// Connections are closed when the test ends.
func startTarget(t *testing.T, handle func(c net.Conn)) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	testDone := make(chan struct{})
	t.Cleanup(func() {
		close(testDone)
		_ = l.Close()
	})

	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				<-testDone
				_ = c.Close()
			}()
			go handle(c)
		}
	}()

	return l.Addr().String()
}

func echo(c net.Conn) {
	_, _ = io.Copy(c, c)
}

func requireEcho(t *testing.T, conn net.Conn) {
	req := require.New(t)
	req.NoError(conn.SetDeadline(time.Now().Add(ioLimit)))

	_, err := conn.Write([]byte("ping"))
	req.NoError(err)

	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	req.NoError(err)
	req.Equal("ping", string(buf))
}

// newIdentity loads a real identity whose certificate serves as client cert, server cert and CA,
// valid for 127.0.0.1.
func newIdentity(t *testing.T) *identity.TokenId {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "proxytest"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	keyDer, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	certPem := "pem:" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPem := "pem:" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDer}))

	id, err := identity.LoadIdentity(identity.Config{
		Key:        keyPem,
		Cert:       certPem,
		ServerKey:  keyPem,
		ServerCert: certPem,
		CA:         certPem,
	})
	require.NoError(t, err)
	return &identity.TokenId{Identity: id, Token: "proxytest"}
}

func TestDialThroughGoproxy(t *testing.T) {
	target := startTarget(t, echo)
	httpProxy := startGoproxy(t, nil)

	conn, err := proxies.NewHttpConnectProxyDialer(nil, httpProxy.addr, nil, time.Second).Dial("tcp", target)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	httpProxy.requireTunnelled(t, target)
	requireEcho(t, conn)
}

func TestDialThroughGoproxyKeepsServerFirstGreeting(t *testing.T) {
	const greeting = "SSH-2.0-test\r\n"

	// The target speaks first, as an SSH server does. goproxy usually answers before the greeting
	// arrives, so this checks the greeting survives a real proxy; transport's proxies tests cover a
	// greeting that arrives in the same read as the response.
	target := startTarget(t, func(c net.Conn) {
		_, _ = io.WriteString(c, greeting)
	})
	httpProxy := startGoproxy(t, nil)

	conn, err := proxies.NewHttpConnectProxyDialer(nil, httpProxy.addr, nil, time.Second).Dial("tcp", target)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()

	httpProxy.requireTunnelled(t, target)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(ioLimit)))
	buf := make([]byte, len(greeting))
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	require.Equal(t, greeting, string(buf))
}

func TestDialThroughGoproxyWithBasicAuth(t *testing.T) {
	req := require.New(t)

	target := startTarget(t, echo)
	httpProxy := startGoproxy(t, func(server *goproxy.ProxyHttpServer) {
		auth.ProxyBasic(server, "test", func(user, password string) bool {
			return user == "user" && password == "pass"
		})
	})

	credentials := &proxy.Auth{User: "user", Password: "pass"}
	authenticated, err := proxies.NewHttpConnectProxyDialer(nil, httpProxy.addr, credentials, time.Second).Dial("tcp", target)
	req.NoError(err)
	defer func() { _ = authenticated.Close() }()

	httpProxy.requireTunnelled(t, target)
	requireEcho(t, authenticated)

	anonymous, err := proxies.NewHttpConnectProxyDialer(nil, httpProxy.addr, nil, time.Second).Dial("tcp", target)
	if anonymous != nil {
		_ = anonymous.Close()
	}
	req.Nil(anonymous)
	req.ErrorContains(err, "received 407 instead of 200 OK")
}

func TestTlsDialThroughGoproxy(t *testing.T) {
	req := require.New(t)

	id := newIdentity(t)

	l, err := gotls.Listen("tcp", "127.0.0.1:0", id.ServerTLSConfig())
	req.NoError(err)
	defer func() { _ = l.Close() }()

	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(c, "hello")
		_ = c.Close()
	}()

	target := l.Addr().String()
	httpProxy := startGoproxy(t, nil)

	transport.AddAddressParser(tls.AddressParser{})
	addr, err := transport.ParseAddress("tls:" + target)
	req.NoError(err)

	proxyConfig := transport.Configuration{
		transport.KeyProxy: map[interface{}]interface{}{
			"type":    string(transport.ProxyTypeHttpConnect),
			"address": httpProxy.addr,
		},
	}
	conn, err := addr.Dial("proxytest", id, time.Second, proxyConfig)
	req.NoError(err)
	defer func() { _ = conn.Close() }()

	httpProxy.requireTunnelled(t, target)

	req.NoError(conn.SetReadDeadline(time.Now().Add(ioLimit)))
	buf, err := io.ReadAll(conn)
	req.NoError(err)
	req.Equal("hello", string(buf))
}
