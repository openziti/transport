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

package tls

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/openziti/identity"
	"github.com/openziti/transport/v2"
	"github.com/stretchr/testify/require"
)

// startConnectProxy runs a fake HTTP CONNECT proxy on a loopback port. Each CONNECT is answered with
// 200 and then handed to tunnel along with a reader holding anything the client already sent. Every
// accepted connection is closed when the test ends.
func startConnectProxy(t *testing.T, tunnel func(c net.Conn, br *bufio.Reader, target string)) string {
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
			go func() {
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if _, err = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
					return
				}
				tunnel(c, br, req.Host)
			}()
		}
	}()

	return l.Addr().String()
}

func dialTls(t *testing.T, targetAddr, proxyAddr string, timeout time.Duration) (transport.Conn, error) {
	transport.AddAddressParser(AddressParser{})
	addr, err := transport.ParseAddress("tls:" + targetAddr)
	require.NoError(t, err)

	clientIdentity := &identity.TokenId{Identity: clientId, Token: "client"}
	proxyConf := &transport.ProxyConfiguration{Type: transport.ProxyTypeHttpConnect, Address: proxyAddr}
	return Dial(*(addr.(*address)), "test-dialer", clientIdentity, timeout, proxyConf)
}

func TestDialThroughProxy(t *testing.T) {
	req := require.New(t)

	l, err := tls.Listen("tcp", "127.0.0.1:0", serverId.ServerTLSConfig())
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

	proxyAddr := startConnectProxy(t, func(c net.Conn, br *bufio.Reader, target string) {
		upstream, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer func() { _ = upstream.Close() }()
		go func() { _, _ = io.Copy(upstream, br) }()
		_, _ = io.Copy(c, upstream)
	})

	conn, err := dialTls(t, l.Addr().String(), proxyAddr, time.Second)
	req.NoError(err)
	defer func() { _ = conn.Close() }()

	buf, err := io.ReadAll(conn)
	req.NoError(err)
	req.Equal("hello", string(buf))
}

func TestDialThroughProxyTimesOutWhenTargetNeverHandshakes(t *testing.T) {
	proxyAddr := startConnectProxy(t, func(net.Conn, *bufio.Reader, string) {})

	type result struct {
		conn transport.Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := dialTls(t, "127.0.0.1:1", proxyAddr, 200*time.Millisecond)
		done <- result{conn, err}
	}()

	select {
	case r := <-done:
		if r.conn != nil {
			_ = r.conn.Close()
		}
		require.Error(t, r.err, "dial returned before the TLS handshake completed")
	case <-time.After(5 * time.Second):
		t.Fatal("dial still blocked after 5s")
	}
}
