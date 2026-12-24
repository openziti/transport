//go:build !js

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

package wss

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/openziti/identity"
	"github.com/openziti/transport/v2"
	"github.com/pkg/errors"
	"github.com/stretchr/testify/require"
)

// testIdentity supplies the client TLS config the wss dialer uses. Any other identity.Identity method
// panics on the nil embedded interface.
type testIdentity struct {
	identity.Identity
	client *tls.Config
}

func (self *testIdentity) ClientTLSConfig() *tls.Config {
	return self.client.Clone()
}

// newTestCert returns a self-signed client and server certificate for 127.0.0.1, and a pool that trusts
// it.
func newTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "wss-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// clientIdentity presents cert and trusts pool. It offers http/1.1 by ALPN, which the shared TLS listener
// needs to pick the wss handler.
func clientIdentity(cert tls.Certificate, pool *x509.CertPool) *identity.TokenId {
	config := &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool, NextProtos: []string{"http/1.1"}}
	return &identity.TokenId{Identity: &testIdentity{client: config}, Token: "client"}
}

// serverIdentity loads cert as a real identity, so the listener runs identity's own TLS config
// callbacks. cert also serves as the identity's CA.
func serverIdentity(t *testing.T, cert tls.Certificate) *identity.TokenId {
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	require.NoError(t, err)

	certPem := "pem:" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	keyPem := "pem:" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))

	id, err := identity.LoadIdentity(identity.Config{
		Key:        keyPem,
		Cert:       certPem,
		ServerKey:  keyPem,
		ServerCert: certPem,
		CA:         certPem,
	})
	require.NoError(t, err)
	return &identity.TokenId{Identity: id, Token: "server"}
}

// freeLoopbackAddress returns a loopback address with a port that was free when checked.
func freeLoopbackAddress(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := l.Addr().String()
	require.NoError(t, l.Close())
	return address
}

func TestListenerAcceptsTlsOverWebsocket(t *testing.T) {
	req := require.New(t)

	cert, pool := newTestCert(t)
	bindAddress := freeLoopbackAddress(t)

	closer, err := Listen(bindAddress, "test", serverIdentity(t, cert), func(c transport.Conn) {
		_, _ = io.WriteString(c, "hello")
	}, nil)
	req.NoError(err)
	defer func() { _ = closer.Close() }()

	u := url.URL{Scheme: "wss", Host: bindAddress, Path: "/ws"}
	conn, err := Dial("test", u, clientIdentity(cert, pool), time.Second, nil)
	req.NoError(err)
	defer func() { _ = conn.Close() }()

	buf := make([]byte, len("hello"))
	_, err = io.ReadFull(conn, buf)
	req.NoError(err)
	req.Equal("hello", string(buf))
}

// startWebsocketServer serves websocket upgrades over TLS with cert and hands each upgraded connection
// to handle. With a nil handle, upgrade requests are never answered. Connections are held open until
// the test ends.
func startWebsocketServer(t *testing.T, cert tls.Certificate, handle func(ws *websocket.Conn)) url.URL {
	testDone := make(chan struct{})
	upgrader := websocket.Upgrader{}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handle == nil {
			<-testDone
			return
		}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.Close() }()
		handle(ws)
		<-testDone
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()

	t.Cleanup(func() {
		close(testDone)
		srv.Close()
	})

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	u.Scheme = "wss"
	u.Path = "/ws"
	return *u
}

// requireDialFails dials u with a short timeout and fails the test unless the dial returns an error
// well within the limit.
func requireDialFails(t *testing.T, u url.URL, cert tls.Certificate, pool *x509.CertPool) {
	type result struct {
		conn transport.Conn
		err  error
	}

	done := make(chan result, 1)
	go func() {
		conn, err := Dial("test", u, clientIdentity(cert, pool), 200*time.Millisecond, nil)
		done <- result{conn, err}
	}()

	select {
	case r := <-done:
		if r.conn != nil {
			_ = r.conn.Close()
		}
		require.Error(t, r.err, "dial succeeded against a peer that never completes the handshake")
	case <-time.After(5 * time.Second):
		t.Fatal("dial still blocked after 5s")
	}
}

func TestDialRunsTlsOverWebsocket(t *testing.T) {
	req := require.New(t)

	cert, pool := newTestCert(t)
	u := startWebsocketServer(t, cert, func(ws *websocket.Conn) {
		tlsConn := tls.Server(&connImpl{ws: ws}, &tls.Config{Certificates: []tls.Certificate{cert}})
		_, _ = io.WriteString(tlsConn, "hello")
	})

	conn, err := Dial("test", u, clientIdentity(cert, pool), time.Second, nil)
	req.NoError(err)
	defer func() { _ = conn.Close() }()

	buf := make([]byte, len("hello"))
	_, err = io.ReadFull(conn, buf)
	req.NoError(err)
	req.Equal("hello", string(buf))
	req.Nil(websocket.DefaultDialer.TLSClientConfig, "Dial changed the shared default dialer")
}

func TestDialTimesOutWhenTlsOverWebsocketNeverHandshakes(t *testing.T) {
	cert, pool := newTestCert(t)
	u := startWebsocketServer(t, cert, func(*websocket.Conn) {})
	requireDialFails(t, u, cert, pool)
}

func TestDialTimesOutWhenUpgradeIsNeverAnswered(t *testing.T) {
	cert, pool := newTestCert(t)
	u := startWebsocketServer(t, cert, nil)
	requireDialFails(t, u, cert, pool)
}

func TestListenerClosesWebsocketThatNeverStartsTls(t *testing.T) {
	req := require.New(t)

	cert, pool := newTestCert(t)
	bindAddress := freeLoopbackAddress(t)

	closer, err := Listen(bindAddress, "test", serverIdentity(t, cert), func(transport.Conn) {}, transport.Configuration{"handshakeTimeout": 1})
	req.NoError(err)
	defer func() { _ = closer.Close() }()

	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{RootCAs: pool, NextProtos: []string{"http/1.1"}}}
	ws, _, err := dialer.Dial("wss://"+bindAddress+"/ws", nil)
	req.NoError(err)
	defer func() { _ = ws.Close() }()

	// Upgrade, then never send a ClientHello. The listener should give up and close the websocket.
	req.NoError(ws.SetReadDeadline(time.Now().Add(5 * time.Second)))
	_, _, err = ws.ReadMessage()
	req.Error(err)

	// gorilla hides the deadline error behind its own type, so check Timeout rather than errors.Is.
	var netErr net.Error
	req.False(errors.As(err, &netErr) && netErr.Timeout(), "listener still waiting for the TLS handshake after 5s")
}

func TestKeepAliveRecordsPongsWhileAnotherGoroutineReads(t *testing.T) {
	req := require.New(t)

	cert, pool := newTestCert(t)
	connC := make(chan *connImpl, 1)
	u := startWebsocketServer(t, cert, func(ws *websocket.Conn) {
		conn := &connImpl{
			ws:  ws,
			log: slog.New(slog.DiscardHandler),
			cfg: &Config{PingInterval: 10 * time.Millisecond, PongTimeout: time.Minute},
		}
		conn.keepAlive()
		connC <- conn

		// Read as the goroutine handed the connection would; gorilla handles pongs inside these reads.
		buf := make([]byte, 16)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	})

	dialer := websocket.Dialer{TLSClientConfig: &tls.Config{RootCAs: pool}}
	ws, _, err := dialer.Dial(u.String(), nil)
	req.NoError(err)
	defer func() { _ = ws.Close() }()

	// The client answers pings while it reads.
	go func() {
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}()

	conn := <-connC
	start := conn.lastPong.Load()
	req.Eventually(func() bool { return conn.lastPong.Load().After(start) }, 5*time.Second, 10*time.Millisecond, "no pong recorded")
}
