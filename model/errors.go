package model

import "fmt"

// HostUnreachableError is returned when the TCP connection to the host could not be established.
type HostUnreachableError struct {
	IPv4 string
	Err  error
}

// Error returns the error message including the host and the underlying error.
func (e *HostUnreachableError) Error() string {
	return fmt.Sprintf("host %s unreachable: %v", e.IPv4, e.Err)
}

// Unwrap returns the underlying error.
func (e *HostUnreachableError) Unwrap() error {
	return e.Err
}

// HandshakeTimeoutError is returned when the TCP connection is established, but no ServerHello is received before the
// handshake deadline expires.
type HandshakeTimeoutError struct {
	IPv4 string
	Err  error
}

// Error returns the error message including the host and the underlying error.
func (e *HandshakeTimeoutError) Error() string {
	return fmt.Sprintf("handshake with host %s timed out: %v", e.IPv4, e.Err)
}

// Unwrap returns the underlying error.
func (e *HandshakeTimeoutError) Unwrap() error {
	return e.Err
}

// UnofferedCipherSuiteError is returned when a server selects a cipher suite that was not offered in the ClientHello.
type UnofferedCipherSuiteError struct {
	CipherSuite uint16
}

// Error returns the error message including the selected cipher suite.
func (e *UnofferedCipherSuiteError) Error() string {
	return fmt.Sprintf("server selected cipher suite 0x%04x that was not offered", e.CipherSuite)
}
