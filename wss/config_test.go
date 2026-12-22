//go:build !js

package wss

import (
	"testing"

	"github.com/openziti/identity"
	"github.com/stretchr/testify/require"
)

func Test_Config_Dump(t *testing.T) {
	t.Run("the dump leaves out every key field", func(t *testing.T) {
		req := require.New(t)
		id, err := newWssTestIdentity()
		req.NoError(err)
		idConfig := id.GetConfig()
		idConfig.ServerKey = idConfig.Key
		idConfig.AltServerCerts = []identity.ServerPair{{ServerCert: idConfig.ServerCert, ServerKey: idConfig.Key}}
		cfg := NewDefaultConfig()
		cfg.Identity = id

		dump := cfg.Dump("ws.Config")

		req.NotContains(dump, "PRIVATE KEY", "the dump must not hold key material")
		req.NotContains(dump, "key", "the dump must not name a key field")
	})

	t.Run("the dump keeps the server certificate", func(t *testing.T) {
		req := require.New(t)
		id, err := newWssTestIdentity()
		req.NoError(err)
		cfg := NewDefaultConfig()
		cfg.Identity = id

		dump := cfg.Dump("ws.Config")

		req.Contains(dump, "serverCert")
		req.Contains(dump, "BEGIN CERTIFICATE")
	})
}
