package writer

import (
	"encoding/csv"
	"log"
	"maps"
	"os"
	"slices"
	"strconv"

	"github.com/LucaTer0808/ESAE_Scanner/model"
)

func WriteToCSV(ana <-chan model.Analysis, outputPath string) error {
	file, err := os.OpenFile(outputPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	headers := []string{
		"CH Count", "TLS1.0 Result", "TLS 1.1 Result", "TLS 1.2 Result",
		"TLS 1.3 Result", "Supported cipher suites", "Supported groups",
		"Ciphersuite preference", "Group preference with keyshare", "Group preference without keyshare",
		"Ciphersuite error", "Group error", "Version error", "SCSV Protection",
	}
	if err := writer.Write(headers); err != nil {
		log.Printf("Failed to write headers: %v", err)
	}
	tlsVersions := slices.Sorted(maps.Keys(model.ValidTLSVersions))
	for analysis := range ana {
		finalOut := make([]string, 0, 14)
		finalOut = append(finalOut, strconv.Itoa(analysis.Count))
		for _, version := range tlsVersions {
			result, ok := analysis.TLSResults[model.TLSVersion(version)]
			if !ok {
				finalOut = append(finalOut, "-")
			} else {
				finalOut = append(finalOut, result.String())
			}
		}
		// TODO  add supported ciphersuites and groups

		finalOut = append(finalOut, analysis.CipherSuitePref.String())
		finalOut = append(finalOut, analysis.SupportedGroupsPrefWithKS.String())
		finalOut = append(finalOut, analysis.SupportedGroupsPrefNoKS.String())
		finalOut = append(finalOut, analysis.CipherErrorBehaviour.String())
		finalOut = append(finalOut, analysis.GroupErrorBehaviour.String())
		finalOut = append(finalOut, analysis.VersionErrorBehaviour.String())
		finalOut = append(finalOut, strconv.FormatBool(analysis.SCSVWorks))

		if err := writer.Write(finalOut); err != nil {
			log.Printf("Failed to write row: %v", err)
		}

	}
	writer.Flush()
	return writer.Error()
}
