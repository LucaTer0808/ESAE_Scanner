package model

type Configuration struct {
	Workers          uint64
	FilePath         string
	OutputPath       string
	BlocklistPath    string
	GlobalRateLimit  uint64
	IPRateLimit      uint64
	CleanupInterval  uint64
	DialTimeout      uint64
	HandshakeTimeout uint64
	MaxTries         uint64
}
