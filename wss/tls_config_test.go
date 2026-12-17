//go:build !js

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
	"net/http"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/openziti/foundation/v2/tlz"
	"github.com/openziti/identity"
	"github.com/openziti/transport/v2"
	transporttls "github.com/openziti/transport/v2/tls"
	"github.com/stretchr/testify/require"
)

func newWssTestIdentity() (*identity.TokenId, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "wss test CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDer, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		return nil, err
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "wss test leaf"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1).To4()},
	}
	leafDer, err := x509.CreateCertificate(rand.Reader, leafTemplate, caTemplate, leafKey.Public(), caKey)
	if err != nil {
		return nil, err
	}
	leafKeyDer, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, err
	}

	leafPem := "pem:" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDer}))
	id, err := identity.LoadIdentity(identity.Config{
		Key:        "pem:" + string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDer})),
		Cert:       leafPem,
		ServerCert: leafPem,
		CA:         "pem:" + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDer})),
	})
	if err != nil {
		return nil, err
	}

	return &identity.TokenId{Identity: id, Token: "wss-test"}, nil
}

func holdUntilClosed(c transport.Conn) {
	_, _ = c.Read(make([]byte, 1))
	_ = c.Close()
}

type wssTestServer struct {
	id       *identity.TokenId
	upgrader websocket.Upgrader
}

func (self *wssTestServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ws, err := self.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = ws.Close() }()

	tlsConn := tls.Server(&connImpl{ws: ws}, self.id.ServerTLSConfig())
	if err = tlsConn.Handshake(); err != nil {
		return
	}
	_, _ = tlsConn.Read(make([]byte, 1))
}

func startWssTestServer(bindAddress string, id *identity.TokenId, httpsMinVersion uint16) (io.Closer, error) {
	httpsConfig := id.ServerTLSConfig()
	httpsConfig.ClientAuth = tls.NoClientCert
	httpsConfig.MinVersion = httpsMinVersion

	listener, err := tls.Listen("tcp", bindAddress, httpsConfig)
	if err != nil {
		return nil, err
	}

	server := &http.Server{Handler: &wssTestServer{id: id}}
	go func() { _ = server.Serve(listener) }()

	return server, nil
}

func dialWssForTlsVersion(addr address, id *identity.TokenId, tcfg transport.Configuration) (uint16, error) {
	conn, err := addr.Dial("test-dialer", id, 5*time.Second, tcfg)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()

	tlsConn := conn.(*transporttls.Connection)
	if err = tlsConn.Handshake(); err != nil {
		return 0, err
	}

	return tlsConn.ConnectionState().Version, nil
}

func dialWssListenerForInnerTlsVersion(hostPort string, id *identity.TokenId) (uint16, error) {
	dialer := websocket.Dialer{
		TLSClientConfig: &tls.Config{
			RootCAs:    id.CA(),
			NextProtos: []string{"http/1.1"},
		},
	}
	ws, _, err := dialer.Dial("wss://"+hostPort+"/ws", nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = ws.Close() }()

	innerConfig := id.ClientTLSConfig()
	innerConfig.ServerName = "localhost"
	tlsConn := tls.Client(&connImpl{ws: ws}, innerConfig)
	if err = tlsConn.Handshake(); err != nil {
		return 0, err
	}

	return tlsConn.ConnectionState().Version, nil
}

func Test_WssDialerReachesWssListener(t *testing.T) {
	req := require.New(t)
	id, err := newWssTestIdentity()
	req.NoError(err)
	addr := address{hostname: "localhost", port: 14465}
	listener, err := addr.Listen("plain", id, holdUntilClosed, transport.Configuration{})
	req.NoError(err)
	defer func() { _ = listener.Close() }()

	version, err := dialWssForTlsVersion(addr, id, transport.Configuration{})

	req.NoError(err)
	req.Equal(uint16(tls.VersionTLS13), version)
}

func Test_WssListenerTlsConfigOverride(t *testing.T) {
	t.Run("a listener without tlsConfig negotiates TLS 1.3 inside the websocket", func(t *testing.T) {
		req := require.New(t)
		id, err := newWssTestIdentity()
		req.NoError(err)
		addr := address{hostname: "localhost", port: 14461}
		listener, err := addr.Listen("plain", id, holdUntilClosed, transport.Configuration{})
		req.NoError(err)
		defer func() { _ = listener.Close() }()

		version, err := dialWssListenerForInnerTlsVersion("localhost:14461", id)

		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS13), version)
	})

	t.Run("a listener override applies to the HTTPS socket", func(t *testing.T) {
		req := require.New(t)
		id, err := newWssTestIdentity()
		req.NoError(err)
		addr := address{hostname: "localhost", port: 14462}
		listenerCfg := transport.Configuration{
			transport.KeyTlsConfig: &tlz.Config{MinVersion: tls.VersionTLS13},
		}
		tls12Client := &tls.Config{
			RootCAs:    id.CA(),
			ServerName: "localhost",
			NextProtos: []string{"http/1.1"},
			MaxVersion: tls.VersionTLS12,
		}
		listener, err := addr.Listen("tls13", id, holdUntilClosed, listenerCfg)
		req.NoError(err)
		defer func() { _ = listener.Close() }()

		_, err = tls.Dial("tcp", "localhost:14462", tls12Client)

		req.Error(err)
	})

	t.Run("a listener override applies to the TLS inside the websocket", func(t *testing.T) {
		req := require.New(t)
		id, err := newWssTestIdentity()
		req.NoError(err)
		addr := address{hostname: "localhost", port: 14463}
		listenerCfg := transport.Configuration{
			transport.KeyTlsConfig: &tlz.Config{MaxVersion: tls.VersionTLS12},
		}
		listener, err := addr.Listen("tls12", id, holdUntilClosed, listenerCfg)
		req.NoError(err)
		defer func() { _ = listener.Close() }()

		version, err := dialWssListenerForInnerTlsVersion("localhost:14463", id)

		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version)
	})

	t.Run("a tlsConfig value of the wrong type fails the listen", func(t *testing.T) {
		req := require.New(t)
		id, err := newWssTestIdentity()
		req.NoError(err)
		addr := address{hostname: "localhost", port: 14464}
		badCfg := transport.Configuration{transport.KeyTlsConfig: "TLS1.3"}

		_, err = addr.Listen("bad", id, holdUntilClosed, badCfg)

		req.ErrorContains(err, transport.KeyTlsConfig)
	})
}

func Test_WssDialerTlsConfigOverride(t *testing.T) {
	t.Run("a dialer without tlsConfig negotiates TLS 1.3 inside the websocket", func(t *testing.T) {
		req := require.New(t)
		id, err := newWssTestIdentity()
		req.NoError(err)
		addr := address{hostname: "localhost", port: 14471}
		server, err := startWssTestServer("localhost:14471", id, tls.VersionTLS12)
		req.NoError(err)
		defer func() { _ = server.Close() }()

		version, err := dialWssForTlsVersion(addr, id, transport.Configuration{})

		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS13), version)
	})

	t.Run("a dialer override applies to the TLS inside the websocket", func(t *testing.T) {
		req := require.New(t)
		id, err := newWssTestIdentity()
		req.NoError(err)
		addr := address{hostname: "localhost", port: 14472}
		dialerCfg := transport.Configuration{
			transport.KeyTlsConfig: &tlz.Config{MaxVersion: tls.VersionTLS12},
		}
		server, err := startWssTestServer("localhost:14472", id, tls.VersionTLS12)
		req.NoError(err)
		defer func() { _ = server.Close() }()

		version, err := dialWssForTlsVersion(addr, id, dialerCfg)

		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version)
	})

	t.Run("a dialer override applies to the HTTPS socket", func(t *testing.T) {
		req := require.New(t)
		id, err := newWssTestIdentity()
		req.NoError(err)
		addr := address{hostname: "localhost", port: 14473}
		dialerCfg := transport.Configuration{
			transport.KeyTlsConfig: &tlz.Config{MaxVersion: tls.VersionTLS12},
		}
		server, err := startWssTestServer("localhost:14473", id, tls.VersionTLS13)
		req.NoError(err)
		defer func() { _ = server.Close() }()

		_, err = addr.Dial("test-dialer", id, 5*time.Second, dialerCfg)

		req.Error(err, "an HTTPS socket that requires TLS 1.3 must refuse a dialer limited to TLS 1.2")
	})

	t.Run("a tlsConfig value of the wrong type fails the dial", func(t *testing.T) {
		req := require.New(t)
		id, err := newWssTestIdentity()
		req.NoError(err)
		addr := address{hostname: "localhost", port: 14474}
		badCfg := transport.Configuration{transport.KeyTlsConfig: "TLS1.3"}

		_, err = addr.Dial("test-dialer", id, time.Second, badCfg)

		req.ErrorContains(err, transport.KeyTlsConfig)
	})
}
