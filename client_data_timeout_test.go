package smtp

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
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

func TestClientDataNotTerminatedPreservesDebugPipeTimeout(t *testing.T) {
	reader, debug, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reader.Close()
		_ = debug.Close()
	})
	if err := debug.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		if errors.Is(err, os.ErrNoDeadline) {
			t.Skip("pipe write deadlines are unavailable")
		}
		t.Fatal(err)
	}

	var wire bytes.Buffer
	data := startClientDataForFlushTest(t, &wire)
	if _, err := io.WriteString(data, "message\r\n"); err != nil {
		t.Fatal(err)
	}
	data.client.DebugWriter = debug
	_, err = data.CloseWithResponse()
	if !errors.Is(err, ErrDataNotTerminated) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("DATA error = %v, want deadline exceeded matching ErrDataNotTerminated", err)
	}
	var cause *os.PathError
	if !errors.As(err, &cause) {
		t.Fatalf("DATA error = %v, want underlying *os.PathError", err)
	}
	if !os.IsTimeout(err) {
		t.Errorf("os.IsTimeout(%v) = false, want true", err)
	}
	if _, ok := err.(net.Error); ok {
		t.Errorf("DATA error type = %T, want a timeout without net.Error", err)
	}
}

func TestDataNotTerminatedPreservesTimeoutOnlyErrors(t *testing.T) {
	for _, test := range []struct {
		name       string
		cause      error
		hasTimeout bool
	}{
		{"system call deadline", os.NewSyscallError("write", os.ErrDeadlineExceeded), true},
		{"link deadline", &os.LinkError{Op: "link", Err: os.ErrDeadlineExceeded}, true},
		{"file permission error", &os.PathError{Op: "write", Err: os.ErrPermission}, true},
		{"ordinary error", errors.New("write failed"), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := markDataNotTerminated(test.cause)
			if !errors.Is(err, ErrDataNotTerminated) || !errors.Is(err, test.cause) {
				t.Fatalf("marked error = %v, want %v matching ErrDataNotTerminated", err, test.cause)
			}
			if got, want := os.IsTimeout(err), os.IsTimeout(test.cause); got != want {
				t.Errorf("os.IsTimeout(%v) = %t, want %t", err, got, want)
			}
			if _, got := err.(interface{ Timeout() bool }); got != test.hasTimeout {
				t.Errorf("marked error %T has Timeout method = %t, want %t", err, got, test.hasTimeout)
			}
			if _, ok := err.(net.Error); ok {
				t.Errorf("marked error type = %T, want a type without net.Error", err)
			}
		})
	}
}
