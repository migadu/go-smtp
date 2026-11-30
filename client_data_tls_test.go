package smtp

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

type dataTLSWriteConn struct {
	net.Conn
	writeErr     error
	writeThrough bool
}

func (c *dataTLSWriteConn) Write(p []byte) (int, error) {
	if c.writeErr == nil {
		return c.Conn.Write(p)
	}
	if !c.writeThrough {
		return 0, c.writeErr
	}
	n, err := c.Conn.Write(p)
	if err != nil {
		return n, err
	}
	return n, c.writeErr
}

type dataTLSWriteObserver func([]byte)

func (observe dataTLSWriteObserver) Write(p []byte) (int, error) {
	observe(p)
	return len(p), nil
}

func TestClientDataCloseTLSWriteError(t *testing.T) {
	cert, err := tls.X509KeyPair(localhostCert, localhostKey)
	if err != nil {
		t.Fatal(err)
	}
	serverConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	clientConfig := &tls.Config{InsecureSkipVerify: true}
	writeErr := errors.New("transport write failed")

	for _, test := range []struct {
		name              string
		startTLS          bool
		decorateTLS       bool
		nestedTLS         bool
		writeThrough      bool
		failAfterDot      bool
		wantTerminator    string
		wantNotTerminated bool
	}{
		{name: "external TLS with lost final write acknowledgement", writeThrough: true, failAfterDot: true, wantTerminator: ".\r\n"},
		{name: "external TLS with failed final write", failAfterDot: true, wantTerminator: "."},
		{name: "decorated TLS with lost final write acknowledgement", decorateTLS: true, writeThrough: true, failAfterDot: true, wantTerminator: ".\r\n"},
		{name: "decorated TLS with lost prefix write acknowledgement", decorateTLS: true, writeThrough: true, wantTerminator: ".", wantNotTerminated: true},
		{name: "external TLS with zero transport progress", wantNotTerminated: true},
		{name: "STARTTLS with lost write acknowledgement", startTLS: true, writeThrough: true, wantTerminator: ".\r\n"},
		{name: "STARTTLS with zero transport progress", startTLS: true, wantNotTerminated: true},
		{name: "STARTTLS inside TLS with lost final write acknowledgement", startTLS: true, nestedTLS: true, writeThrough: true, failAfterDot: true, wantTerminator: ".\r\n"},
		{name: "STARTTLS inside decorated TLS with lost final write acknowledgement", startTLS: true, nestedTLS: true, decorateTLS: true, writeThrough: true, failAfterDot: true, wantTerminator: ".\r\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			local, peer := net.Pipe()
			defer local.Close()
			defer peer.Close()
			if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			peerDone := make(chan error, 1)
			go func() {
				defer peer.Close()
				serverConn := peer
				if test.nestedTLS {
					serverConn = tls.Server(serverConn, serverConfig)
				}
				peerDone <- receiveDataTLSWriteTest(serverConn, serverConfig, test.startTLS, test.wantTerminator)
			}()

			transport := &dataTLSWriteConn{Conn: local, writeThrough: test.writeThrough}
			var conn net.Conn = transport
			if test.nestedTLS || !test.startTLS {
				conn = tls.Client(conn, clientConfig)
			} else {
				// The fault injector reports exactly what the raw pipe accepted.
				conn = &sentCounter{Conn: conn}
			}
			if test.decorateTLS {
				conn = &quitTLSDecorator{Conn: conn}
			}
			var client *Client
			if test.startTLS {
				var err error
				client, err = NewClientStartTLS(conn, clientConfig)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				client = NewClient(conn)
			}
			data := startClientDataForTest(t, client)
			if _, err := io.WriteString(data, "message\r\n"); err != nil {
				t.Fatal(err)
			}
			if err := data.Flush(); err != nil {
				t.Fatal(err)
			}
			if test.failAfterDot {
				// DebugWriter observes the dot after the transport accepts it,
				// before the client attempts to send the final CRLF.
				client.DebugWriter = dataTLSWriteObserver(func(p []byte) {
					if string(p) == "." {
						transport.writeErr = writeErr
					}
				})
			} else {
				transport.writeErr = writeErr
			}
			_, closeErr := data.CloseWithResponse()
			_ = local.Close()
			if err := <-peerDone; err != nil {
				t.Fatal(err)
			}
			if !errors.Is(closeErr, writeErr) || errors.Is(closeErr, ErrDataNotTerminated) != test.wantNotTerminated {
				t.Fatalf("CloseWithResponse = %v, matches ErrDataNotTerminated = %t, want error %v and match = %t", closeErr, errors.Is(closeErr, ErrDataNotTerminated), writeErr, test.wantNotTerminated)
			}
		})
	}
}

func receiveDataTLSWriteTest(conn net.Conn, config *tls.Config, startTLS bool, wantTerminator string) error {
	if startTLS {
		r := bufio.NewReader(conn)
		if err := dataTLSExchange(conn, r, "220 hello\r\n", "EHLO localhost\r\n"); err != nil {
			return err
		}
		if err := dataTLSExchange(conn, r, "250-hello\r\n250 STARTTLS\r\n", "STARTTLS\r\n"); err != nil {
			return err
		}
		if _, err := io.WriteString(conn, "220 ready for TLS\r\n"); err != nil {
			return err
		}
	}
	peer := tls.Server(conn, config)
	r := bufio.NewReader(peer)
	greeting := "220 hello\r\n"
	if startTLS {
		greeting = ""
	}
	for _, exchange := range []struct{ reply, command string }{
		{greeting, "EHLO localhost\r\n"},
		{"250 hello\r\n", "MAIL FROM:<sender@example.com>\r\n"},
		{"250 sender\r\n", "RCPT TO:<recipient@example.com>\r\n"},
		{"250 recipient\r\n", "DATA\r\n"},
		{"354 send data\r\n", "message\r\n"},
	} {
		if err := dataTLSExchange(peer, r, exchange.reply, exchange.command); err != nil {
			return err
		}
	}
	line, err := r.ReadString('\n')
	complete := wantTerminator == ".\r\n"
	if line != wantTerminator || (complete && err != nil) || (!complete && !errors.Is(err, io.EOF)) {
		return fmt.Errorf("peer received %q, %v, want terminator %q", line, err, wantTerminator)
	}
	return nil
}

func dataTLSExchange(w io.Writer, r *bufio.Reader, reply, command string) error {
	if reply != "" {
		if _, err := io.WriteString(w, reply); err != nil {
			return err
		}
	}
	line, err := r.ReadString('\n')
	if err != nil || line != command {
		return fmt.Errorf("peer received %q, %v, want %q", line, err, command)
	}
	return nil
}
