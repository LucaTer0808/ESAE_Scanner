package connection

import (
	"net"
	"time"

	"github.com/LucaTer0808/ESAE_Scanner/model"
	utls "github.com/refraction-networking/utls"
)

const (
	dialTimeout      = 5 * time.Second
	handshakeTimeout = 10 * time.Second
)

func SendClientHello(ch *utls.ClientHelloSpec, ipv4 string) (*utls.PubServerHelloMsg, error) {
	conn, err := buildConnection(ipv4)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.ApplyPreset(ch)

	handshakeErr := conn.Handshake()

	if serverHello := conn.HandshakeState.ServerHello; serverHello != nil {
		return serverHello, nil
	}

	return nil, handshakeErr
}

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
