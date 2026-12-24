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
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/openziti/foundation/v2/logging"
	"github.com/pkg/errors"
	"golang.org/x/net/proxy"
)

var (
	_ proxy.Dialer        = (*HttpConnectProxyDialer)(nil)
	_ proxy.ContextDialer = (*HttpConnectProxyDialer)(nil)
)

// expiredDeadline is a deadline in the past, which fails pending reads and writes immediately.
var expiredDeadline = time.Unix(1, 0)

// NewHttpConnectProxyDialer returns a dialer that reaches targets through the HTTP CONNECT proxy at
// addr. dialer opens the connection to the proxy; nil means a net.Dialer. A timeout greater than zero
// bounds each dial as a whole, from connecting to the proxy through reading its response. auth, if
// non-nil, is sent as basic credentials in the CONNECT request's Proxy-Authorization header.
func NewHttpConnectProxyDialer(dialer proxy.Dialer, addr string, auth *proxy.Auth, timeout time.Duration) *HttpConnectProxyDialer {
	return &HttpConnectProxyDialer{
		dialer:  dialer,
		address: addr,
		auth:    auth,
		timeout: timeout,
	}
}

// HttpConnectProxyDialer dials targets through an HTTP CONNECT proxy. It implements proxy.Dialer and
// proxy.ContextDialer.
type HttpConnectProxyDialer struct {
	dialer  proxy.Dialer
	address string
	auth    *proxy.Auth
	timeout time.Duration
}

// Dial is DialContext with a background context.
func (self *HttpConnectProxyDialer) Dial(network, addr string) (net.Conn, error) {
	return self.DialContext(context.Background(), network, addr)
}

// DialContext connects to addr through the proxy and returns the tunneled connection with no deadline
// set. ctx and the dialer's timeout both bound the dial, and whichever ends first applies. If the
// dialer given to NewHttpConnectProxyDialer doesn't implement proxy.ContextDialer, its Dial is left
// running when the dial ends first, and a connection it returns afterward is closed.
func (self *HttpConnectProxyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if self.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, self.timeout)
		defer cancel()
	}

	c, err := self.dialProxy(ctx, network)
	if err != nil {
		return nil, errors.Wrapf(err, "unable to connect to proxy server at %s", self.address)
	}

	if err = self.connect(ctx, c, addr); err != nil {
		if closeErr := c.Close(); closeErr != nil {
			logging.For("transport.proxies").Error("failed to close connection to proxy after connect error", "error", closeErr)
		}
		return nil, err
	}

	return c, nil
}

func (self *HttpConnectProxyDialer) dialProxy(ctx context.Context, network string) (net.Conn, error) {
	dialer := self.dialer
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	if contextDialer, ok := dialer.(proxy.ContextDialer); ok {
		return contextDialer.DialContext(ctx, network, self.address)
	}
	if ctx.Done() == nil {
		return dialer.Dial(network, self.address)
	}

	type result struct {
		conn net.Conn
		err  error
	}
	resultC := make(chan result, 1)
	go func() {
		conn, err := dialer.Dial(network, self.address)
		resultC <- result{conn, err}
	}()

	select {
	case r := <-resultC:
		return r.conn, r.err
	case <-ctx.Done():
		// Only the abandoned dial's result is closed here, never one already handed to the caller.
		go func() {
			if r := <-resultC; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, context.Cause(ctx)
	}
}

// Connect sends a CONNECT request for addr over c, an open connection to the proxy, and reads the
// response. A timeout greater than zero bounds the exchange with a deadline on c, which is cleared
// again on success. On error, c is unusable and the caller closes it.
func (self *HttpConnectProxyDialer) Connect(c net.Conn, addr string) error {
	ctx := context.Background()
	if self.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, self.timeout)
		defer cancel()
	}
	return self.connect(ctx, c, addr)
}

// connect runs the CONNECT exchange on c, bounded by ctx. If ctx can end, its deadline is set on c, and
// ending ctx expires that deadline so a blocked write or read returns.
func (self *HttpConnectProxyDialer) connect(ctx context.Context, c net.Conn, addr string) (err error) {
	if ctx.Done() == nil {
		return self.exchange(c, addr)
	}

	deadline, _ := ctx.Deadline()
	if err = c.SetDeadline(deadline); err != nil {
		return errors.Wrapf(err, "unable to set deadline for connect request to proxy server at %s", self.address)
	}

	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(expiredDeadline) })
	defer func() {
		if stop() {
			if clearErr := c.SetDeadline(time.Time{}); clearErr != nil && err == nil {
				err = errors.Wrapf(clearErr, "unable to clear deadline after connect request to proxy server at %s", self.address)
			}
		} else if err == nil {
			// ctx ended, and its callback may still expire c's deadline, so c can't be handed back.
			err = errors.Wrapf(context.Cause(ctx), "connect request to proxy server at %s abandoned", self.address)
		}
	}()

	return self.exchange(c, addr)
}

func (self *HttpConnectProxyDialer) exchange(c net.Conn, addr string) error {
	log := logging.For("transport.proxies")

	log.Debug("create connect request", "addr", addr)

	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: addr},
		Host:   addr,
		Header: http.Header{},
		Close:  false,
	}
	if self.auth != nil {
		credentials := base64.StdEncoding.EncodeToString([]byte(self.auth.User + ":" + self.auth.Password))
		req.Header.Set("Proxy-Authorization", "Basic "+credentials)
	}
	req.Header.Set("User-Agent", "ziti-transport")

	if err := req.Write(c); err != nil {
		return errors.Wrapf(err, "unable to send connect request to proxy server at %s", self.address)
	}

	// Any bytes after the response headers come from the target, so the reader must not buffer past them.
	resp, err := http.ReadResponse(bufio.NewReader(oneByteReader{c}), req)
	if err != nil {
		return errors.Wrapf(err, "unable to read response to connect request to proxy server at %s", self.address)
	}

	if resp.StatusCode != http.StatusOK {
		defer func() { _ = resp.Body.Close() }()
		respBody, _ := io.ReadAll(resp.Body)
		log.Error("proxy returned error", "body", string(respBody))
		return errors.Errorf("received %v instead of 200 OK in response to connect request to proxy server at %s", resp.StatusCode, self.address)
	}

	// A 200 to CONNECT has no body whatever its headers say (RFC 9110 9.3.6); closing resp.Body could
	// read tunnel data, so it is left alone.
	return nil
}

// oneByteReader limits each Read to one byte, so a bufio.Reader over it reads only as far as its caller
// looks.
type oneByteReader struct {
	io.Reader
}

func (self oneByteReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return self.Reader.Read(p)
}
