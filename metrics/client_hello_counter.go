package metrics

import (
	"sync"

	"github.com/LucaTer0808/ESAE_Scanner/model"
)

var mutex = sync.Mutex{}
var clientHelloCounter = make(map[model.Host]uint16)

// RecordClientHello atomically increases the count of send ClientHellos for a host
func RecordClientHello(host model.Host) {
	mutex.Lock()
	defer mutex.Unlock()
	clientHelloCounter[host]++
}

// TakeClientHelloCount returns the count for the host and removes its entry,
// so the map only holds hosts that are currently being scanned.
func TakeClientHelloCount(host model.Host) uint16 {
	mutex.Lock()
	defer mutex.Unlock()
	count := clientHelloCounter[host]
	delete(clientHelloCounter, host)
	return count
}
