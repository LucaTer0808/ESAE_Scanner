package loader

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"strings"

	"github.com/LucaTer0808/ESAE_Scanner/model"
)

// LoadHosts streams valid, non-blocked ip/domain rows from the CSV file into inputChan and closes it when done.
func LoadHosts(inputPath string, blocklist *model.Blocklist, inputChan chan<- model.Host) {
	defer close(inputChan) // the sender has to close the channel to signal no further information will come

	in, err := os.Open(inputPath)
	if err != nil {
		log.Printf("error opening input file: %v", err)
		return
	}
	defer in.Close()

	var sent, invalid, blocked int
	defer func() {
		log.Printf("Loader finished: %d hosts sent, %d invalid rows, %d blocked.", sent, invalid, blocked)
	}()

	inputReader := csv.NewReader(bufio.NewReaderSize(in, 64*1024))
	inputReader.FieldsPerRecord = 2 // two fields per row: ip and domain
	lineCounter := 0

	for {
		line, err := inputReader.Read()
		lineCounter++

		if err == io.EOF {
			return
		}

		if _, ok := errors.AsType[*csv.ParseError](err); ok {
			log.Printf("Skipping malformed csv on line %d: %v", lineCounter, err)
			invalid++
			continue
		}

		if err != nil {
			log.Printf("Irreversible error occurred while parsing line %d, %v. The scan will continue with all hosts found until this point.", lineCounter, err)
			return
		}

		ip := strings.TrimSpace(line[0])
		domain := strings.TrimSpace(line[1])

		parsedIP, err := netip.ParseAddr(ip)

		if err != nil || !parsedIP.Is4() {
			log.Printf("Line %d does not contain a valid IPv4 address.", lineCounter)
			invalid++
			continue
		}

		if !isValidDomain(domain) {
			log.Printf("Line %d does not contain a valid domain (the dot is missing).", lineCounter)
			invalid++
			continue
		}

		if blocklist.IsBlocked(parsedIP) {
			blocked++
			continue
		}

		inputChan <- model.Host{IPv4: parsedIP.String(), Domain: domain}
		sent++
	}
}

// LoadBlockList reads IPv4 addresses and prefixes from the file, ignoring comments (#) and invalid lines.
func LoadBlockList(path string) (model.Blocklist, error) {
	block, err := os.Open(path)
	if err != nil {
		return model.NewBlocklist(), fmt.Errorf("error opening block list file: %w", err)
	}
	defer block.Close()

	blocklist := model.NewBlocklist()
	scanner := bufio.NewScanner(block)
	lineCounter := 0

	for scanner.Scan() {
		lineCounter++
		line := scanner.Text()
		if idx := strings.IndexByte(line, '#'); idx != -1 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if addr, err := netip.ParseAddr(line); err == nil && addr.Is4() {
			blocklist.IPs[addr] = struct{}{}
		} else if prefix, err := netip.ParsePrefix(line); err == nil && prefix.Addr().Is4() {
			blocklist.Prefixes = append(blocklist.Prefixes, prefix.Masked())
		} else {
			log.Printf("Ignoring invalid blocklist entry on line %d: %q", lineCounter, line)
		}
	}

	if err := scanner.Err(); err != nil {
		return model.NewBlocklist(), fmt.Errorf("error reading block list file at line %d: %w", lineCounter, err)
	}

	return blocklist, nil
}

// isValidDomain reports whether domain contains a dot.
func isValidDomain(domain string) bool {
	return strings.Contains(domain, ".")
}
