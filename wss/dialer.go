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
	"context"
	"crypto/tls"
	"net/url"
	"time"

	"github.com/gorilla/websocket"
	"github.com/openziti/foundation/v2/logging"
	"github.com/openziti/identity"
	"github.com/openziti/transport/v2"
	transporttls "github.com/openziti/transport/v2/tls"
)

var log = logging.For("transport.wss")

// Dial opens a websocket to u and runs a TLS session over it as i. A timeout greater than zero bounds
// the websocket upgrade and the TLS handshake together.
func Dial(name string, u url.URL, i *identity.TokenId, timeout time.Duration, _ transport.Configuration) (transport.Conn, error) {
	ctx := context.Background()
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	tlsConfig := ClientTLSConfig(u, i)

	// A copy, so the identity's TLS config stays off the shared default dialer.
	dialer := *websocket.DefaultDialer
	dialer.TLSClientConfig = tlsConfig

	wsConn, httpResp, err := dialer.DialContext(ctx, u.String(), nil)
	if err != nil {
		return nil, err
	}
	log.Debug("httpResp", "status", httpResp.Status)

	tlsConn := tls.Client(&connImpl{ws: wsConn}, tlsConfig)
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		_ = wsConn.Close()
		return nil, err
	}

	detail := &transport.ConnectionDetail{
		Address: Type + ":" + u.Host,
		InBound: false,
		Name:    name,
	}
	return transporttls.NewConnection(detail, tlsConn), nil
}

func DialWithLocalBinding(name string, u url.URL, localBinding string, i *identity.TokenId, timeout time.Duration, tcfg transport.Configuration) (transport.Conn, error) {
	return Dial(name, u, i, timeout, tcfg)
}
