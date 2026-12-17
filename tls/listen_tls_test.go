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
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// freeLoopbackAddress returns a loopback address with a port that was free when checked.
func freeLoopbackAddress(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := l.Addr().String()
	require.NoError(t, l.Close())
	return address
}

// newPipeConnection returns a Connection over one end of a pipe, and the other end, which reads EOF
// once the Connection is closed.
func newPipeConnection(t *testing.T) (*Connection, net.Conn) {
	local, peer := net.Pipe()
	t.Cleanup(func() {
		_ = local.Close()
		_ = peer.Close()
	})
	return &Connection{Conn: tls.Client(local, &tls.Config{InsecureSkipVerify: true})}, peer
}

func requireClosed(t *testing.T, peer net.Conn) {
	// A pipe refuses deadlines once its other end is closed, which is the case this checks for.
	_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := peer.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "connection left open")
}

func TestListenTLSCloseClosesWaitingAndLateConnections(t *testing.T) {
	req := require.New(t)

	l, err := ListenTLS(freeLoopbackAddress(t), "test", &tls.Config{NextProtos: []string{"test-proto"}})
	req.NoError(err)
	listener := l.(*tlsListener)

	waiting, waitingPeer := newPipeConnection(t)
	listener.tlsAccept(waiting)

	req.NoError(listener.Close())
	requireClosed(t, waitingPeer)

	late, latePeer := newPipeConnection(t)
	req.NotPanics(func() { listener.tlsAccept(late) }, "a handshake finishing after Close must not panic")
	requireClosed(t, latePeer)

	_, err = listener.Accept()
	req.ErrorIs(err, net.ErrClosed)
}

func TestListenTLSFailsHandshakeWhenGetConfigForClientFails(t *testing.T) {
	config := serverId.ServerTLSConfig()
	config.ClientAuth = tls.NoClientCert
	config.NextProtos = []string{"test-proto"}
	config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return nil, errors.New("no config for this client")
	}

	address := freeLoopbackAddress(t)
	l, err := ListenTLS(address, "test", config)
	require.NoError(t, err)
	defer func() { _ = l.Close() }()

	conn, err := tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"test-proto"}})
	if err == nil {
		_ = conn.Close()
	}
	require.Error(t, err, "handshake succeeded with the handler's base config after GetConfigForClient failed")
}

func TestListenTLSAcceptReturnsNoConnectionAfterClose(t *testing.T) {
	l, err := ListenTLS(freeLoopbackAddress(t), "test", &tls.Config{NextProtos: []string{"test-proto"}})
	require.NoError(t, err)
	listener := l.(*tlsListener)
	require.NoError(t, listener.Close())

	// Accept spins while late handshakes deliver connections, so it is often selecting when a send lands.
	stop := make(chan struct{})
	defer close(stop)
	accepted := make(chan net.Conn, 1)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if conn, err := listener.Accept(); err == nil {
				accepted <- conn
				return
			}
		}
	}()

	for i := 0; i < 5000; i++ {
		late, latePeer := newPipeConnection(t)
		listener.tlsAccept(late)

		select {
		case conn := <-accepted:
			_ = conn.Close()
			t.Fatalf("Accept returned a connection after Close, on late connection %d", i)
		default:
		}
		requireClosed(t, latePeer)
	}
}

func TestListenTLSAcceptClosesConnectionQueuedAfterClose(t *testing.T) {
	l, err := ListenTLS(freeLoopbackAddress(t), "test", &tls.Config{NextProtos: []string{"test-proto"}})
	require.NoError(t, err)
	listener := l.(*tlsListener)
	require.NoError(t, listener.Close())

	// Queue each connection directly, as a handshake that won its send after Close would. With both
	// connCh and closeNotify ready, each Accept picks either at random, so every iteration has an even
	// chance of reaching a queued connection.
	for i := 0; i < 100; i++ {
		queued, queuedPeer := newPipeConnection(t)
		listener.connCh <- queued

		conn, err := listener.Accept()
		if conn != nil {
			_ = conn.Close()
		}
		require.ErrorIs(t, err, net.ErrClosed, "Accept returned a connection queued after Close, on iteration %d", i)

		listener.closeQueued()
		requireClosed(t, queuedPeer)
	}
}
