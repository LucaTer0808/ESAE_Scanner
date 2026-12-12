package model

type ErrorBehaviour int

const (
	Ignore ErrorBehaviour = iota
	TLS
	TCP
)
