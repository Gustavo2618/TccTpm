package metrics

import (
	"encoding/csv"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

const (
	RunIDHeader = "X-Attestation-Run-ID"
	timingFile  = "attestation_server_timings.csv"
)

var writeMu sync.Mutex

func Measure(stage string, next http.HandlerFunc) http.HandlerFunc {
	return measureToFile(timingFile, stage, next)
}

func measureToFile(path, stage string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		runID := r.Header.Get(RunIDHeader)
		start := time.Now()
		defer func() {
			if runID == "" {
				return
			}
			if err := appendSample(path, runID, stage, time.Since(start)); err != nil {
				log.Printf("Nao foi possivel gravar a medicao do servidor: %v", err)
			}
		}()

		next(w, r)
	}
}

func appendSample(path, runID, stage string, elapsed time.Duration) error {
	writeMu.Lock()
	defer writeMu.Unlock()

	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}

	info, err := file.Stat()
	if err != nil {
		file.Close()
		return err
	}

	writer := csv.NewWriter(file)
	if info.Size() == 0 {
		if err := writer.Write([]string{"run_id", "stage", "duration_ms"}); err != nil {
			file.Close()
			return err
		}
	}

	durationMs := float64(elapsed) / float64(time.Millisecond)
	record := []string{runID, stage, strconv.FormatFloat(durationMs, 'f', 6, 64)}
	if err := writer.Write(record); err != nil {
		file.Close()
		return err
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}
