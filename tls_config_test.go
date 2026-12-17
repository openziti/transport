package transport

import (
	"crypto/tls"
	"testing"

	"github.com/openziti/foundation/v2/tlz"
	"github.com/stretchr/testify/require"
)

func Test_Configuration_GetTlsConfig(t *testing.T) {
	t.Run("a nil configuration has no TLS config", func(t *testing.T) {
		req := require.New(t)
		var tcfg Configuration

		tlsConfig, err := tcfg.GetTlsConfig()

		req.NoError(err)
		req.Nil(tlsConfig)
	})

	t.Run("a configuration without the key has no TLS config", func(t *testing.T) {
		req := require.New(t)
		tcfg := Configuration{KeyProtocol: "ziti-edge"}

		tlsConfig, err := tcfg.GetTlsConfig()

		req.NoError(err)
		req.Nil(tlsConfig)
	})

	t.Run("the typed value under the key is returned", func(t *testing.T) {
		req := require.New(t)
		expected := &tlz.Config{MinVersion: tls.VersionTLS13}
		tcfg := Configuration{KeyTlsConfig: expected}

		tlsConfig, err := tcfg.GetTlsConfig()

		req.NoError(err)
		req.Same(expected, tlsConfig)
	})

	t.Run("a value of another type fails", func(t *testing.T) {
		req := require.New(t)
		tcfg := Configuration{KeyTlsConfig: map[interface{}]interface{}{"minTLSVersion": "TLS1.3"}}

		_, err := tcfg.GetTlsConfig()

		req.ErrorContains(err, KeyTlsConfig)
	})
}
