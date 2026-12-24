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

package proxies

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/proxy"
)

const (
	target = "example.com:443"

	// dialLimit is how long a test waits for a dial that should fail on its own timeout or context.
	dialLimit = 5 * time.Second
)

// startProxy runs a fake proxy on a loopback port, handing each accepted connection to handle. Every
// accepted connection is closed when the test ends, which also releases any dial still blocked on it.
func startProxy(t *testing.T, handle func(c net.Conn)) string {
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

// silent accepts the CONNECT and never answers.
func silent(net.Conn) {}

// tunnelToEcho answers the CONNECT with 200 and then echoes whatever the client sends.
func tunnelToEcho(c net.Conn) {
	br := bufio.NewReader(c)
	if _, err := http.ReadRequest(br); err != nil {
		return
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	_, _ = io.Copy(c, br)
}

// badGateway answers the CONNECT with 502.
func badGateway(c net.Conn) {
	if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
		return
	}
	_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 3\r\n\r\nbad")
}

// dialWithin runs dial and fails the test if it hasn't returned within dialLimit.
func dialWithin(t *testing.T, dial func() (net.Conn, error)) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}

	done := make(chan result, 1)
	go func() {
		c, err := dial()
		done <- result{c, err}
	}()

	select {
	case r := <-done:
		return r.conn, r.err
	case <-time.After(dialLimit):
		t.Fatalf("dial still blocked after %v", dialLimit)
		return nil, nil
	}
}

func TestDialTimesOutWhenProxyNeverAnswers(t *testing.T) {
	proxyAddr := startProxy(t, silent)
	dialer := NewHttpConnectProxyDialer(nil, proxyAddr, nil, 200*time.Millisecond)

	conn, err := dialWithin(t, func() (net.Conn, error) {
		return dialer.Dial("tcp", target)
	})

	require.Nil(t, conn)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}

func TestDialContextDeadlineWhenProxyNeverAnswers(t *testing.T) {
	proxyAddr := startProxy(t, silent)
	dialer := NewHttpConnectProxyDialer(nil, proxyAddr, nil, 0)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	conn, err := dialWithin(t, func() (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", target)
	})

	require.Nil(t, conn)
	require.Error(t, err)
}

func TestDialContextCancelWhenProxyNeverAnswers(t *testing.T) {
	proxyAddr := startProxy(t, silent)
	dialer := NewHttpConnectProxyDialer(nil, proxyAddr, nil, 0)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)

	conn, err := dialWithin(t, func() (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", target)
	})

	require.Nil(t, conn)
	require.Error(t, err)
}

func TestConnectTimesOutWhenProxyNeverAnswers(t *testing.T) {
	proxyAddr := startProxy(t, silent)
	dialer := NewHttpConnectProxyDialer(nil, proxyAddr, nil, 200*time.Millisecond)

	c, err := net.Dial("tcp", proxyAddr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()

	_, err = dialWithin(t, func() (net.Conn, error) {
		return nil, dialer.Connect(c, target)
	})

	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}

func TestDialLeavesNoDeadlineOnTunnel(t *testing.T) {
	req := require.New(t)

	proxyAddr := startProxy(t, tunnelToEcho)
	timeout := 100 * time.Millisecond
	dialer := NewHttpConnectProxyDialer(nil, proxyAddr, nil, timeout)

	conn, err := dialer.Dial("tcp", target)
	req.NoError(err)
	defer func() { _ = conn.Close() }()

	time.Sleep(3 * timeout)

	_, err = conn.Write([]byte("ping"))
	req.NoError(err)

	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	req.NoError(err)
	req.Equal("ping", string(buf))
}

func TestDialReportsProxyError(t *testing.T) {
	proxyAddr := startProxy(t, badGateway)
	dialer := NewHttpConnectProxyDialer(nil, proxyAddr, nil, time.Second)

	conn, err := dialer.Dial("tcp", target)

	require.Nil(t, conn)
	require.ErrorContains(t, err, "received 502 instead of 200 OK")
}

// blockingDialer is a plain proxy.Dialer, with no DialContext. Its Dial blocks until release is closed
// and then returns one end of a pipe; peer is the other end.
type blockingDialer struct {
	release chan struct{}
	local   net.Conn
	peer    net.Conn
}

func newBlockingDialer(t *testing.T) *blockingDialer {
	local, peer := net.Pipe()
	t.Cleanup(func() {
		_ = local.Close()
		_ = peer.Close()
	})
	return &blockingDialer{release: make(chan struct{}), local: local, peer: peer}
}

func (self *blockingDialer) Dial(string, string) (net.Conn, error) {
	<-self.release
	return self.local, nil
}

// requireLateConnClosed releases inner's Dial and requires the connection it returns to be closed.
func requireLateConnClosed(t *testing.T, inner *blockingDialer) {
	close(inner.release)
	// A pipe refuses deadlines once its other end is closed, which is the case this checks for.
	_ = inner.peer.SetReadDeadline(time.Now().Add(dialLimit))
	_, err := inner.peer.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "connection returned after the dial ended was left open")
}

func TestDialContextCancelWhileInnerDialerBlocks(t *testing.T) {
	inner := newBlockingDialer(t)
	dialer := NewHttpConnectProxyDialer(inner, "proxy.invalid:3128", nil, 0)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)

	conn, err := dialWithin(t, func() (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", target)
	})

	require.Nil(t, conn)
	require.ErrorIs(t, err, context.Canceled)
	requireLateConnClosed(t, inner)
}

func TestDialTimesOutWhileInnerDialerBlocks(t *testing.T) {
	inner := newBlockingDialer(t)
	dialer := NewHttpConnectProxyDialer(inner, "proxy.invalid:3128", nil, 200*time.Millisecond)

	conn, err := dialWithin(t, func() (net.Conn, error) {
		return dialer.Dial("tcp", target)
	})

	require.Nil(t, conn)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	requireLateConnClosed(t, inner)
}

// plainDialer is a proxy.Dialer with no DialContext.
type plainDialer struct{}

func (plainDialer) Dial(network, addr string) (net.Conn, error) {
	return net.Dial(network, addr)
}

func TestDialContextCancelAfterSuccessLeavesTunnelOpen(t *testing.T) {
	req := require.New(t)

	proxyAddr := startProxy(t, tunnelToEcho)
	dialer := NewHttpConnectProxyDialer(plainDialer{}, proxyAddr, nil, 0)

	ctx, cancel := context.WithCancel(context.Background())
	conn, err := dialer.DialContext(ctx, "tcp", target)
	req.NoError(err)
	defer func() { _ = conn.Close() }()

	// The connection is the caller's once DialContext returns, so ending ctx must leave it alone. The
	// sleep gives anything still watching ctx time to act.
	cancel()
	time.Sleep(100 * time.Millisecond)

	// Setting a deadline here would overwrite one a late callback set, so a timer bounds the echo instead.
	watchdog := time.AfterFunc(dialLimit, func() { _ = conn.Close() })
	defer watchdog.Stop()

	_, err = conn.Write([]byte("ping"))
	req.NoError(err)

	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	req.NoError(err)
	req.Equal("ping", string(buf))
}

func TestDialKeepsTunnelBytesSentWithResponse(t *testing.T) {
	const greeting = "SSH-2.0-test\r\n"

	tests := []struct {
		name     string
		response string
	}{
		{"http/1.1", "HTTP/1.1 200 Connection established\r\n\r\n"},
		{"http/1.0", "HTTP/1.0 200 Connection established\r\n\r\n"},
		{"content-length on 200", "HTTP/1.1 200 Connection established\r\nContent-Length: 5\r\n\r\n"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req := require.New(t)

			// One write, so the target's greeting arrives together with the proxy's response.
			proxyAddr := startProxy(t, func(c net.Conn) {
				if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
					return
				}
				_, _ = io.WriteString(c, test.response+greeting)
			})

			conn, err := NewHttpConnectProxyDialer(nil, proxyAddr, nil, time.Second).Dial("tcp", target)
			req.NoError(err)
			defer func() { _ = conn.Close() }()

			req.NoError(conn.SetReadDeadline(time.Now().Add(dialLimit)))
			buf := make([]byte, len(greeting))
			_, err = io.ReadFull(conn, buf)
			req.NoError(err)
			req.Equal(greeting, string(buf))
		})
	}
}

func TestDialSendsProxyAuthorization(t *testing.T) {
	proxyAddr := startProxy(t, func(c net.Conn) {
		r, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		switch {
		case r.Header.Get("Authorization") != "":
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		case r.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz": // user:pass
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
		default:
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		}
	})

	auth := &proxy.Auth{User: "user", Password: "pass"}
	conn, err := NewHttpConnectProxyDialer(nil, proxyAddr, auth, time.Second).Dial("tcp", target)
	require.NoError(t, err)
	_ = conn.Close()
}
