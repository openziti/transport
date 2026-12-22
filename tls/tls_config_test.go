package tls

import (
	"crypto/tls"
	"testing"
	"time"

	"github.com/openziti/foundation/v2/tlz"
	"github.com/openziti/identity"
	"github.com/openziti/transport/v2"
	"github.com/stretchr/testify/require"
)

func greetUntilClosed(c transport.Conn) {
	_, _ = c.Write([]byte("hello"))
	_, _ = c.Read(make([]byte, 1))
	_ = c.Close()
}

func dialForTlsVersion(addr address, tcfg transport.Configuration) (uint16, error) {
	clt := &identity.TokenId{Identity: clientId, Token: "client"}

	conn, err := addr.Dial("test-dialer", clt, time.Second, tcfg)
	if err != nil {
		return 0, err
	}
	defer func() { _ = conn.Close() }()

	if _, err = conn.Read(make([]byte, 64)); err != nil {
		return 0, err
	}

	return conn.(*Connection).ConnectionState().Version, nil
}

func Test_TlsConfigOverride(t *testing.T) {
	server := &identity.TokenId{Identity: serverId, Token: "test"}

	t.Run("a listener and a dialer without tlsConfig negotiate TLS 1.3", func(t *testing.T) {
		req := require.New(t)
		addr := address{hostname: "localhost", port: 14451}
		listener, err := addr.Listen("plain", server, greetUntilClosed, transport.Configuration{})
		req.NoError(err)
		defer func() { _ = listener.Close() }()

		version, err := dialForTlsVersion(addr, transport.Configuration{})

		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS13), version)
	})

	t.Run("a listener override refuses a dialer below its minimum", func(t *testing.T) {
		req := require.New(t)
		addr := address{hostname: "localhost", port: 14452}
		listenerCfg := transport.Configuration{
			transport.KeyTlsConfig: &tlz.Config{MinVersion: tls.VersionTLS13},
		}
		dialerCfg := transport.Configuration{
			transport.KeyTlsConfig: &tlz.Config{MaxVersion: tls.VersionTLS12},
		}
		listener, err := addr.Listen("tls13", server, greetUntilClosed, listenerCfg)
		req.NoError(err)
		defer func() { _ = listener.Close() }()

		_, err = dialForTlsVersion(addr, dialerCfg)

		req.Error(err)
	})

	t.Run("a listener override sets the negotiated version", func(t *testing.T) {
		req := require.New(t)
		addr := address{hostname: "localhost", port: 14453}
		listenerCfg := transport.Configuration{
			transport.KeyTlsConfig: &tlz.Config{MaxVersion: tls.VersionTLS12},
		}
		listener, err := addr.Listen("tls12", server, greetUntilClosed, listenerCfg)
		req.NoError(err)
		defer func() { _ = listener.Close() }()

		version, err := dialForTlsVersion(addr, transport.Configuration{})

		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version)
	})

	t.Run("a dialer override sets the negotiated version", func(t *testing.T) {
		req := require.New(t)
		addr := address{hostname: "localhost", port: 14454}
		dialerCfg := transport.Configuration{
			transport.KeyTlsConfig: &tlz.Config{MaxVersion: tls.VersionTLS12},
		}
		listener, err := addr.Listen("plain", server, greetUntilClosed, transport.Configuration{})
		req.NoError(err)
		defer func() { _ = listener.Close() }()

		version, err := dialForTlsVersion(addr, dialerCfg)

		req.NoError(err)
		req.Equal(uint16(tls.VersionTLS12), version)
	})

	t.Run("a dialer override sets the offered cipher suites", func(t *testing.T) {
		req := require.New(t)
		addr := address{hostname: "localhost", port: 14455}
		dialerCfg := transport.Configuration{
			transport.KeyTlsConfig: &tlz.Config{
				MaxVersion:   tls.VersionTLS12,
				CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
			},
		}
		clt := &identity.TokenId{Identity: clientId, Token: "client"}
		listener, err := addr.Listen("plain", server, greetUntilClosed, transport.Configuration{})
		req.NoError(err)
		defer func() { _ = listener.Close() }()

		conn, err := addr.Dial("test-dialer", clt, time.Second, dialerCfg)

		req.NoError(err)
		defer func() { _ = conn.Close() }()
		req.Equal(tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, conn.(*Connection).ConnectionState().CipherSuite)
	})

	t.Run("two handlers on one port keep their own ranges", func(t *testing.T) {
		req := require.New(t)
		addr := address{hostname: "localhost", port: 14456}
		tls13Cfg := transport.Configuration{
			transport.KeyProtocol:  "only13",
			transport.KeyTlsConfig: &tlz.Config{MinVersion: tls.VersionTLS13},
		}
		tls12Cfg := transport.Configuration{
			transport.KeyProtocol:  "only12",
			transport.KeyTlsConfig: &tlz.Config{MaxVersion: tls.VersionTLS12},
		}
		tls13Listener, err := addr.Listen("only13", server, greetUntilClosed, tls13Cfg)
		req.NoError(err)
		defer func() { _ = tls13Listener.Close() }()
		tls12Listener, err := addr.Listen("only12", server, greetUntilClosed, tls12Cfg)
		req.NoError(err)
		defer func() { _ = tls12Listener.Close() }()

		tls13Version, tls13Err := dialForTlsVersion(addr, transport.Configuration{transport.KeyProtocol: "only13"})
		tls12Version, tls12Err := dialForTlsVersion(addr, transport.Configuration{transport.KeyProtocol: "only12"})
		_, belowMinErr := dialForTlsVersion(addr, transport.Configuration{
			transport.KeyProtocol:  "only13",
			transport.KeyTlsConfig: &tlz.Config{MaxVersion: tls.VersionTLS12},
		})

		req.NoError(tls13Err)
		req.Equal(uint16(tls.VersionTLS13), tls13Version)
		req.NoError(tls12Err)
		req.Equal(uint16(tls.VersionTLS12), tls12Version)
		req.Error(belowMinErr, "the only13 handler must refuse a TLS 1.2 dialer")
	})

	t.Run("a tlsConfig value of the wrong type fails the listen and the dial", func(t *testing.T) {
		req := require.New(t)
		addr := address{hostname: "localhost", port: 14457}
		badCfg := transport.Configuration{transport.KeyTlsConfig: "TLS1.3"}
		clt := &identity.TokenId{Identity: clientId, Token: "client"}

		_, listenErr := addr.Listen("bad", server, greetUntilClosed, badCfg)
		_, dialErr := addr.Dial("test-dialer", clt, time.Second, badCfg)

		req.ErrorContains(listenErr, transport.KeyTlsConfig)
		req.ErrorContains(dialErr, transport.KeyTlsConfig)
	})
}
