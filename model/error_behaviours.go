package model

type ErrorBehaviour int

const (
	Ignore ErrorBehaviour = iota
	TLS
	TCP
)

func (r ErrorBehaviour) String() string {
	switch r {
	case Ignore:
		return "ignore"
	case TLS:
		return "TLS Alert"
	case TCP:
		return "TCP Error"
	default:
		return "unknown"
	}
}
