package connection

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/LucaTer0808/ESAE_Scanner/limiter"
	"github.com/LucaTer0808/ESAE_Scanner/metrics"
	"github.com/LucaTer0808/ESAE_Scanner/model"
	utls "github.com/refraction-networking/utls"
)

var dialTimeout time.Duration
var handshakeTimeout time.Duration
var tries uint64

// SendClientHello sends the given ClientHello to the host on port 443 and returns the ServerHello it answers with.
func SendClientHello(ch *utls.ClientHelloSpec, host model.Host) (*utls.PubServerHelloMsg, error) {
	var serverHello *utls.PubServerHelloMsg
	var err error
	var sentTries = uint64(0)

	for {
		if sentTries == tries {
			break
		}

		serverHello, err = sendClientHello(ch, host)
		sentTries++

		if err == nil {
			break
		}
	}

	return serverHello, err
}

// buildConnection opens a TCP connection to the host on port 443 and wraps it in an utls client connection.
func buildConnection(ipv4 string) (*utls.UConn, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ipv4, "443"), dialTimeout)
	if err != nil {
		return nil, &model.HostUnreachableError{IPv4: ipv4, Err: err} // if no TCP connection can be established
	}
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))

	uconn := utls.UClient(conn, &utls.Config{
		InsecureSkipVerify: true, // we only care about the negotiated parameters, not about the certificate
	}, utls.HelloCustom)

	return uconn, nil
}

// SetTimeoutConfiguration sets the dial and handshake timeouts from cfg in seconds.
func SetTimeoutConfiguration(cfg model.Configuration) {
	dialTimeout = time.Duration(cfg.DialTimeout) * time.Second
	handshakeTimeout = time.Duration(cfg.HandshakeTimeout) * time.Second
}

// SetTriesConfiguration sets the maximum attempts per ClientHello request.
func SetTriesConfiguration(cfg model.Configuration) {
	tries = cfg.MaxTries
}

// sendClientHello waits for rate limiting, sends one ClientHello, and returns its ServerHello or an error.
func sendClientHello(ch *utls.ClientHelloSpec, host model.Host) (*utls.PubServerHelloMsg, error) {
	limiter.Wait(context.Background(), host.IPv4)
	conn, err := buildConnection(host.IPv4)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.ApplyPreset(ch)

	metrics.RecordClientHello(host)

	handshakeErr := conn.Handshake()

	if serverHello := conn.HandshakeState.ServerHello; serverHello != nil {
		return serverHello, nil
	}

	// the deadline expired without a ServerHello, which is different from the server actively aborting the handshake
	if netErr, ok := errors.AsType[net.Error](handshakeErr); ok && netErr.Timeout() {
		return nil, &model.HandshakeTimeoutError{IPv4: host.IPv4, Err: handshakeErr}
	}

	return nil, handshakeErr
}
