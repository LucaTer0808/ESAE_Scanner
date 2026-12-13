package writer

import (
	"encoding/csv"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/LucaTer0808/ESAE_Scanner/model"
	utls "github.com/refraction-networking/utls"
)

func WriteToCSV(ana <-chan model.Analysis, outputPath string) error {
	file, err := os.OpenFile(outputPath, os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}

	if info.Size() != 0 {
		var answer string
		var confirmed bool
		for !confirmed {
			question := "A file exists at the provided output path. Should it be overriden?"
			fmt.Printf("%s (y/n): ", question)
			if _, err := fmt.Scan(&answer); err != nil {
				return fmt.Errorf("failed to read confirmation: %w", err)
			}
			switch strings.ToLower(answer) {
			case "y", "yes":
				confirmed = true
			case "n", "no":
				return errors.New("no valid output path")
			default:
				fmt.Println("Invalid input. Please enter y or n.")
			}
		}
		if err := file.Truncate(0); err != nil {
			return err
		}
		if _, err := file.Seek(0, 0); err != nil {
			return err
		}
	}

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
	tlsVersions := []model.TLSVersion{model.TLS10, model.TLS11, model.TLS12, model.TLS13}
	for analysis := range ana {
		finalOut := make([]string, 0, len(headers))
		finalOut = append(finalOut, strconv.Itoa(analysis.Count))
		for _, version := range tlsVersions {
			result, ok := analysis.TLSResults[version]
			if !ok {
				finalOut = append(finalOut, "-")
			} else {
				finalOut = append(finalOut, result.String())
			}
		}
		var supportedCSNames []string
		for _, cs := range analysis.SupportedCS {
			name, ok := model.AllIANACipherSuites[cs]
			if !ok {
				name = "Unknown"
			}
			supportedCSNames = append(supportedCSNames, name)
		}
		finalOut = append(finalOut, strings.Join(supportedCSNames, ","))
		var supportedGroupNames []string
		for _, g := range analysis.SupportedGroups {
			name, ok := model.AllIANASupportedGroups[utls.CurveID(g)]
			if !ok {
				name = "Unknown"
			}
			supportedGroupNames = append(supportedGroupNames, name)
		}
		finalOut = append(finalOut,
			strings.Join(supportedGroupNames, ","),
			analysis.CipherSuitePref.String(),
			analysis.SupportedGroupsPrefWithKS.String(),
			analysis.SupportedGroupsPrefNoKS.String(),
			analysis.CipherErrorBehavior.String(),
			analysis.GroupErrorBehavior.String(),
			analysis.VersionErrorBehavior.String(),
			strconv.FormatBool(analysis.SCSVWorks),
		)

		if err := writer.Write(finalOut); err != nil {
			log.Printf("Failed to write row: %v", err)
		}

	}
	writer.Flush()
	return writer.Error()
}
