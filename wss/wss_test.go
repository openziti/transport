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
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/openziti/identity"
	"github.com/openziti/transport/v2"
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
