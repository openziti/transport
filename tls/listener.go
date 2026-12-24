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
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openziti/foundation/v2/concurrenz"
	"github.com/openziti/foundation/v2/logging"
	"github.com/openziti/foundation/v2/rate"
	"github.com/openziti/identity"
	"github.com/openziti/transport/v2"
)

const (
	// same as golang Dial default
	keepAlive               = 15 * time.Second
	handshakeTimeoutDefault = 5 * time.Second
)

var noProtocol = ""

type handlerKeyType struct{}

var handlerKey = handlerKeyType{}

var handshakeTimeout concurrenz.AtomicValue[time.Duration]

func SetSharedListenerHandshakeTimeout(timeout time.Duration) {

	handshakeTimeout.Store(timeout)
}

func GetSharedListenerHandshakeTimeout() time.Duration {
	return handshakeTimeout.Load()
}

var rateLimiterAtomic concurrenz.AtomicValue[*rate.AdaptiveRateLimitTracker]

func SetSharedListenerRateLimiter(limiter rate.AdaptiveRateLimitTracker) {
	rateLimiterAtomic.Store(&limiter)
}

func init() {
	var limiter rate.AdaptiveRateLimitTracker = rate.NoOpAdaptiveRateLimitTracker{}
	rateLimiterAtomic.Store(&limiter)

	handshakeTimeout.Store(handshakeTimeoutDefault)
}

func Listen(bindAddress, name string, i *identity.TokenId, acceptF func(transport.Conn), protocols ...string) (io.Closer, error) {
	log := logging.For("transport.tls").With("endpoint", name+"/"+Type+":"+bindAddress)

	config := i.ServerTLSConfig().Clone()
	if len(protocols) > 0 {
		config.NextProtos = append(config.NextProtos, protocols...)
	}
	result := &protocolHandler{
		name:    name,
		tls:     config,
		acceptF: acceptF,
	}

	err := registerWithSharedListener(bindAddress, result)
	if err != nil {
		log.Error("failed to register with shared listener", "error", err)
		return nil, err
	}

	return result, nil
}

type tlsListener struct {
	connCh      chan *Connection
	closeNotify chan struct{}
	handler     *protocolHandler
	closed      atomic.Bool
}

func (self *tlsListener) Accept() (net.Conn, error) {
	select {
	case conn := <-self.connCh:
		// A handshake finishing after Close can still win its send, so check before handing it out.
		if self.closed.Load() {
			_ = conn.Close()
			return nil, net.ErrClosed
		}
		return conn.Conn, nil
	case <-self.closeNotify:
		return nil, net.ErrClosed
	}
}

// Close stops the listener and closes the connections still waiting for Accept, along with any whose
// handshake finishes afterward.
func (self *tlsListener) Close() error {
	var err error
	if self.closed.CompareAndSwap(false, true) {
		err = self.handler.Close()
		close(self.closeNotify)
		self.closeQueued()
	}
	return err
}

func (self *tlsListener) Addr() net.Addr {
	return self.handler.listener.sock.Addr()
}

func (self *tlsListener) tlsAccept(conn transport.Conn) {
	c := conn.(*Connection)
	select {
	case self.connCh <- c:
		// Close may have drained connCh before this send landed.
		if self.closed.Load() {
			self.closeQueued()
		}
	case <-self.closeNotify:
		_ = c.Close()
	}
}

// closeQueued closes the connections waiting in connCh.
func (self *tlsListener) closeQueued() {
	for {
		select {
		case conn := <-self.connCh:
			_ = conn.Close()
		default:
			return
		}
	}
}

// ListenTLS returns a net.Listener attached to the shared listener at bindAddress for the protocols
// (ALPN) in config.NextProtos, for use with http.Server or other standard components. The listener
// keeps a shallow copy of config (see tls.Config.Clone), so the caller may go on to set config's
// fields, for example as an http.Server's TLSConfig, without affecting the listener's handshakes.
// The copy doesn't cover a config that config.GetConfigForClient returns: handshakes use that config
// as it is, so the caller must not hand it to anything that writes it, such as an http.Server.
func ListenTLS(bindAddress, name string, config *tls.Config) (net.Listener, error) {
	log := logging.For("transport.tls").With("endpoint", name+"/"+Type+":"+bindAddress)

	// Registering makes the listener reachable from handshake goroutines, so it must be complete first.
	l := &tlsListener{
		connCh:      make(chan *Connection, 16),
		closeNotify: make(chan struct{}),
	}

	l.handler = &protocolHandler{
		name:    name,
		tls:     config.Clone(),
		acceptF: l.tlsAccept,
	}

	if err := registerWithSharedListener(bindAddress, l.handler); err != nil {
		log.Error("failed to register with shared listener", "error", err)
		return nil, err
	}

	return l, nil
}

type protocolHandler struct {
	name     string
	listener *sharedListener
	tls      *tls.Config
	acceptF  func(conn transport.Conn)
	closed   atomic.Bool
}

func (self *protocolHandler) Close() error {
	if self.closed.CompareAndSwap(false, true) {
		self.listener.remove(self)
		return nil
	}
	return nil
}

var sharedListeners sync.Map

func registerWithSharedListener(bindAddress string, acc *protocolHandler) error {
	sl := &sharedListener{
		address:  bindAddress,
		handlers: make(map[string]*protocolHandler),
	}
	el, found := sharedListeners.LoadOrStore(bindAddress, sl)
	sl = el.(*sharedListener)

	if !found {
		sl.log = logging.For("transport.tls").With("endpoint", Type+":"+bindAddress)

		sl.tlsCfg = &tls.Config{
			GetConfigForClient: sl.getConfig,
		}

		sl.ctx, sl.done = context.WithCancel(context.Background())
		sock, err := tls.Listen("tcp", bindAddress, sl.tlsCfg)
		if err != nil {
			sharedListeners.Delete(bindAddress)
			return err
		}
		sl.sock = sock
		go sl.runAccept()
	}

	protos := acc.tls.NextProtos
	if protos == nil {
		protos = append(protos, "")
	}

	sl.mtx.Lock()
	defer sl.mtx.Unlock()

	// check for conflict
	for _, proto := range protos {
		if _, exists := sl.handlers[proto]; exists {
			return fmt.Errorf("handler for protocol[%s] already exists", proto)
		}
	}

	acc.listener = sl
	for _, proto := range protos {
		sl.handlers[proto] = acc
	}

	return nil
}

type sharedListener struct {
	log      *slog.Logger
	address  string
	tlsCfg   *tls.Config
	mtx      sync.RWMutex
	handlers map[string]*protocolHandler // proto -> protocolHandler
	ctx      context.Context
	done     context.CancelFunc
	sock     net.Listener
}

func (self *sharedListener) processConn(conn *tls.Conn) {
	log := self.log.With("remote", conn.RemoteAddr().String())

	if tcpConn, ok := conn.NetConn().(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
		_ = tcpConn.SetKeepAlive(true)
		_ = tcpConn.SetKeepAlivePeriod(keepAlive)
	}

	timeout := handshakeTimeout.Load()
	if timeout == 0 {
		timeout = 5 * time.Second
	}

	rateLimiter := *rateLimiterAtomic.Load()

	// sharedListener.getConfig will select the right handler during handshake based on ClientHelloInfo
	// no need to do another look up here
	var handler *protocolHandler
	hsCtx, cancelF := context.WithTimeout(context.WithValue(self.ctx, handlerKey, &handler), timeout)
	defer cancelF()

	handshakeF := func(control rate.RateLimitControl) error {
		err := conn.HandshakeContext(hsCtx)
		if err != nil {
			if io.EOF == err {
				control.Backoff()
			} else {
				control.Failed()
			}
			return err
		}
		control.Success()
		return nil
	}

	err := rateLimiter.RunRateLimitedF(fmt.Sprintf("tls handshake from %s", conn.RemoteAddr().String()), handshakeF)

	if err != nil {
		log.Error("handshake failed", "error", err)
		_ = conn.Close()
		return
	}

	proto := conn.ConnectionState().NegotiatedProtocol
	log.With("client", conn.RemoteAddr()).Debug("selected protocol", "protocol", proto)

	connection := &Connection{
		detail: &transport.ConnectionDetail{
			Address: Type + ":" + conn.RemoteAddr().String(),
			InBound: true,
			Name:    handler.name,
		},
		Conn: conn,
	}
	handler.acceptF(connection)
}

func (self *sharedListener) runAccept() {
	log := self.log
	defer log.Info("exited")
	for {
		c, err := self.sock.Accept()
		if err != nil {
			if self.ctx.Err() != nil {
				log.Info("listener closed, exiting", "error", err)
				return
			}
			log.Error("accept failed, exiting", "error", err)
			return
		}

		conn := c.(*tls.Conn)

		go self.processConn(conn)
	}
}

func (self *sharedListener) getConfig(info *tls.ClientHelloInfo) (*tls.Config, error) {
	log := self.log.With("client", info.Conn.RemoteAddr())

	protos := info.SupportedProtos
	log.Debug("client requesting protocols", "protocols", protos)

	ctx := info.Context()
	handlerOut := ctx.Value(handlerKey).(**protocolHandler)

	self.mtx.RLock()
	defer self.mtx.RUnlock()

	var handler *protocolHandler
	var proto string
	if protos == nil && len(self.handlers) == 1 {
		log.Debug("using single protocol as default")
		for p, h := range self.handlers {
			proto, handler = p, h
		}
	} else {
		if protos == nil {
			protos = append(protos, noProtocol)
		}

		// protos is in client preference order, so the first match wins
		for _, p := range protos {
			h, found := self.handlers[p]
			if found {
				log.Debug("found handler for proto", "proto", p)
				handler = h
				proto = p
				break
			}
		}
	}

	if handler != nil {
		*handlerOut = handler
		cfg := handler.tls
		if cfg.GetConfigForClient != nil {
			c, err := cfg.GetConfigForClient(info)
			if err != nil {
				return nil, fmt.Errorf("unable to get TLS config for handler %s: %w", handler.name, err)
			}
			if c != nil {
				cfg = c
			}
		}
		cfg = cfg.Clone()
		cfg.NextProtos = []string{proto}
		return cfg, nil
	}

	return nil, fmt.Errorf("not handler for requested protocols %+v", protos)
}

func (self *sharedListener) remove(h *protocolHandler) {
	self.log.With("name", h.name).Debug("removing handler")

	protos := h.tls.NextProtos
	if protos == nil {
		protos = append(protos, noProtocol)
	}

	self.mtx.Lock()
	defer self.mtx.Unlock()

	for _, p := range protos {
		delete(self.handlers, p)
	}

	if len(self.handlers) == 0 {
		self.log.Debug("no handlers left. stopping")
		sharedListeners.Delete(self.address)
		self.done()
		_ = self.sock.Close()
	}
}
