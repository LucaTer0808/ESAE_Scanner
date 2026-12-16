package writer

import (
	"encoding/csv"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/LucaTer0808/ESAE_Scanner/model"
)

var tlsVersionColumns = []struct {
	version uint16
	name    string
}{
	{version: uint16(model.TLS10), name: "TLS1.0"},
	{version: uint16(model.TLS11), name: "TLS1.1"},
	{version: uint16(model.TLS12), name: "TLS1.2"},
	{version: uint16(model.TLS13), name: "TLS1.3"},
}

// WriteHeaders writes and flushes CSV headers matching the analysis columns.
func WriteHeaders(file *os.File) error {
	csvWriter := csv.NewWriter(file)
	if err := csvWriter.Write(csvHeaders()); err != nil {
		return err
	}
	csvWriter.Flush()
	return csvWriter.Error()
}

func WriteToCSV(file *os.File, ana <-chan model.Analysis, wg *sync.WaitGroup) {
	defer wg.Done()

	csvWriter := csv.NewWriter(file)
	headers := csvHeaders()
	for analysis := range ana {
		finalOut := make([]string, 0, len(headers))
		finalOut = append(finalOut,
			analysis.Host.IPv4,
			analysis.Host.Domain,
			strconv.FormatUint(uint64(analysis.ClientHelloCount), 10),
		)
		for _, version := range tlsVersionColumns {
			result, ok := analysis.SupportedTLSVersions[version.version]
			if !ok {
				finalOut = append(finalOut, "-")
			} else {
				finalOut = append(finalOut, result.String())
			}
		}
		for _, version := range tlsVersionColumns {
			cipherAnalysis, ok := analysis.SupportedCipherSuites[version.version]
			if !ok {
				finalOut = append(finalOut, "-", "-", "-")
				continue
			}
			var cipherSuiteNames []string
			for _, cipherSuite := range cipherAnalysis.CipherSuites {
				name, ok := model.AllIANACipherSuites[cipherSuite]
				if !ok {
					name = "Unknown"
				}
				cipherSuiteNames = append(cipherSuiteNames, name)
			}
			finalOut = append(finalOut,
				formatList(cipherSuiteNames),
				cipherAnalysis.Preference.String(),
				formatError(cipherAnalysis.Err),
			)
		}
		var supportedGroupNames []string
		for _, group := range analysis.SupportedGroups.Groups {
			name, ok := model.AllIANASupportedGroups[group]
			if !ok {
				name = "Unknown"
			}
			supportedGroupNames = append(supportedGroupNames, name)
		}
		finalOut = append(finalOut,
			formatList(supportedGroupNames),
			analysis.SupportedGroups.Preference.String(),
			formatError(analysis.SupportedGroups.Err),
			analysis.TlsErrorBehaviour.String(),
			analysis.CipherSuiteErrorBehaviour.String(),
			analysis.GroupErrorBehavior.String(),
			analysis.SCSVSupport.String(),
		)

		if err := csvWriter.Write(finalOut); err != nil {
			log.Printf("Failed to write row: %v", err)
		}
	}
	csvWriter.Flush()
	if err := csvWriter.Error(); err != nil {
		log.Printf("Failed to write CSV: %v", err)
	}
}

func csvHeaders() []string {
	headers := []string{"IPv4", "Domain", "CH Count"}
	for _, version := range tlsVersionColumns {
		headers = append(headers, version.name+" Result")
	}
	for _, version := range tlsVersionColumns {
		headers = append(headers,
			version.name+" Cipher Suites",
			version.name+" Cipher Suite Preference",
			version.name+" Cipher Suite Error",
		)
	}
	headers = append(headers,
		"TLS1.3 Supported Groups",
		"TLS1.3 Group Preference",
		"TLS1.3 Group Analysis Error",
		"TLS Error Behavior",
		"Cipher Suite Error Behavior",
		"Group Error Behavior",
		"SCSV status",
	)
	return headers
}

func formatList(values []string) string {
	if len(values) == 0 {
		return "-"
	}
	return strings.Join(values, ",")
}

func formatError(err error) string {
	if err == nil {
		return "-"
	}
	return err.Error()
}
