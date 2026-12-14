package metrics

import "sync/atomic"

var TargetsProcessed = atomic.Int64{}
