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
	"net"
	"sync"
	"time"

	"log/slog"

	"github.com/gorilla/websocket"
	"github.com/openziti/foundation/v2/concurrenz"
)

type connImpl struct {
	ws       *websocket.Conn
	leftover []byte
	log      *slog.Logger
	cfg      *Config
	mu       sync.Mutex
	lastPong concurrenz.AtomicValue[time.Time]
}

func (self *connImpl) Read(b []byte) (int, error) {
	if len(self.leftover) > 0 {
		n := copy(b, self.leftover)
		self.leftover = self.leftover[n:]
		return n, nil
	}

	_, buf, err := self.ws.ReadMessage()
	if err != nil {
		return 0, err
	}

	n := copy(b, buf)
	self.leftover = buf[n:]
	return n, nil
}

func (self *connImpl) Write(b []byte) (int, error) {
	self.mu.Lock()
	defer self.mu.Unlock()
	if err := self.ws.WriteMessage(websocket.BinaryMessage, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (self *connImpl) Close() error {
	return self.ws.Close()
}

// keepAlive installs the pong handler and starts pinging. gorilla runs the pong handler from reads, so
// keepAlive must be called before any other goroutine reads the websocket.
func (self *connImpl) keepAlive() {
	self.lastPong.Store(time.Now())
	self.ws.SetPongHandler(func(msg string) error {
		self.log.Debug("connImpl.pongHandler received websocket Pong", "msg", msg)
		self.lastPong.Store(time.Now())
		return nil
	})
	go self.pinger()
}

// pinger sends ping messages on an interval for client keep-alive, and closes the websocket when pongs
// stop arriving within PongTimeout.
func (self *connImpl) pinger() {
	ticker := time.NewTicker(self.cfg.PingInterval)
	defer ticker.Stop()
	for {
		<-ticker.C
		self.log.Debug("connImpl.pinger sending websocket Ping")
		self.mu.Lock()
		err := self.ws.WriteMessage(websocket.PingMessage, []byte("browzerkeepalive"))
		self.mu.Unlock()
		if err != nil {
			self.log.Warn("connImpl.pinger error", "error", err)
			_ = self.ws.Close()
			return
		}
		if time.Since(self.lastPong.Load()) > self.cfg.PongTimeout {
			self.log.Error("connImpl.pinger PongTimeout exceeded, closing WebSocket")
			if err = self.ws.Close(); err != nil {
				self.log.Error("error closing conn after connImpl.pinger PongTimeout exceeded", "error", err)
			}
			return
		}
	}
}

func (self *connImpl) LocalAddr() net.Addr {
	return self.ws.LocalAddr()
}

func (self *connImpl) RemoteAddr() net.Addr {
	return self.ws.RemoteAddr()
}

func (self *connImpl) SetDeadline(t time.Time) error {
	if err := self.ws.SetReadDeadline(t); err != nil {
		return err
	}
	return self.ws.SetWriteDeadline(t)
}

func (self *connImpl) SetReadDeadline(t time.Time) error {
	return self.ws.SetReadDeadline(t)
}

func (self *connImpl) SetWriteDeadline(t time.Time) error {
	return self.ws.SetWriteDeadline(t)
}
