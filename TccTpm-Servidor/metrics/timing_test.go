package metrics

import (
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestMeasureRecordsRequestWithRunID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "timings.csv")
	called := false
	handler := measureToFile(path, "quote_validation", func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusAccepted)
	})

	request := httptest.NewRequest(http.MethodPost, "/", nil)
	request.Header.Set(RunIDHeader, "run-123")
	response := httptest.NewRecorder()
	handler(response, request)

	if !called {
		t.Fatal("wrapped handler was not called")
	}
	if response.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusAccepted)
	}

	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open timing file: %v", err)
	}
	defer file.Close()

	records, err := csv.NewReader(file).ReadAll()
	if err != nil {
		t.Fatalf("read timing CSV: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("record count = %d, want header and one sample", len(records))
	}
	if records[0][0] != "run_id" || records[0][1] != "stage" || records[0][2] != "duration_ms" {
		t.Fatalf("unexpected CSV header: %v", records[0])
	}
	if records[1][0] != "run-123" || records[1][1] != "quote_validation" {
		t.Fatalf("unexpected timing sample: %v", records[1])
	}
}

func TestMeasureDoesNotRecordRequestWithoutRunID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "timings.csv")
	handler := measureToFile(path, "quote_validation", func(http.ResponseWriter, *http.Request) {})

	request := httptest.NewRequest(http.MethodPost, "/", nil)
	response := httptest.NewRecorder()
	handler(response, request)

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("timing file should not be created without run ID; stat error = %v", err)
	}
}
