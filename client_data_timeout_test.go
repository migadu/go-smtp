package smtp

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
)

func TestClientDataNotTerminatedPreservesNetworkTimeout(t *testing.T) {
	for _, phase := range []string{"flush body", "close with buffered body", "close after body flush"} {
		t.Run(phase, func(t *testing.T) {
			wire := &dataFlushTestWriter{}
			data := startClientDataForFlushTest(t, wire)
			if _, err := io.WriteString(data, "message\r\n"); err != nil {
				t.Fatal(err)
			}
			if phase == "close after body flush" {
				if err := data.Flush(); err != nil {
					t.Fatal(err)
				}
			}

			cause := &net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}
			wire.failWith = cause
			var err error
			if phase == "flush body" {
				err = data.Flush()
			} else {
				_, err = data.CloseWithResponse()
			}

			if !errors.Is(err, ErrDataNotTerminated) || !errors.Is(err, cause) {
				t.Fatalf("DATA error = %v, want %v matching ErrDataNotTerminated", err, cause)
			}
			if !os.IsTimeout(err) {
				t.Errorf("os.IsTimeout(%v) = false, want true", err)
			}
			netErr, ok := err.(net.Error)
			if !ok {
				t.Fatalf("DATA error type = %T, want net.Error", err)
			}
			if !netErr.Timeout() || netErr.Temporary() != cause.Temporary() {
				t.Errorf("DATA error did not preserve timeout and temporary results from %v", cause)
			}
		})
	}
}
