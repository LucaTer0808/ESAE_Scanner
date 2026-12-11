package model

import "fmt"

type HostUnreachableError struct {
	IPv4 string
	Err  error
}

func (e *HostUnreachableError) Error() string {
	return fmt.Sprintf("host %s unreachable: %v", e.IPv4, e.Err)
}

func (e *HostUnreachableError) Unwrap() error {
	return e.Err
}