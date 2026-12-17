//go:build js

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

	"nhooyr.io/websocket"

	"github.com/openziti/foundation/v2/logging"
	"github.com/openziti/foundation/v2/tlz"
	"github.com/openziti/identity"
	"github.com/openziti/transport/v2"
	transporttls "github.com/openziti/transport/v2/tls"
)

var log = logging.For("transport.wss")

// Dial opens a websocket to u and returns a TLS connection that runs inside it.
func Dial(name string, u url.URL, i *identity.TokenId, timeout time.Duration, tcfg transport.Configuration) (transport.Conn, error) {
	return DialWithTlsConfig(name, u, i, timeout, tcfg, nil)
}

// DialWithTlsConfig opens a websocket to u and returns a TLS connection that runs inside it. A non-nil
// tlsOverride is applied over the identity's client TLS settings on the TLS inside the websocket. The
// browser owns the HTTPS socket.
func DialWithTlsConfig(name string, u url.URL, i *identity.TokenId, _ time.Duration, _ transport.Configuration, tlsOverride *tlz.Config) (transport.Conn, error) {
	ctx, _ := context.WithTimeout(context.Background(), time.Minute) //cancel //time.Minute)

	log.Debug("dialing websocket", "url", u.String())
	c, httpResp, err := websocket.Dial(ctx, u.String(), nil)
	if err != nil {
		return nil, err
	}
	log.Debug("httpResp", "resp", httpResp)

	conn := websocket.NetConn(ctx, c, websocket.MessageBinary)
	tlsConfig := ClientTLSConfig(u, i)
	if tlsOverride != nil {
		tlsConfig = tlsConfig.Clone()
		tlsOverride.Apply(tlsConfig)
	}
	tlsConn := tls.Client(conn, tlsConfig)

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
