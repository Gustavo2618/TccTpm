package controllers_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"TccTpm/flows"
	"TccTpm/routes"
	"TccTpm/structs"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
	"github.com/gorilla/mux"
)

func newAttestationTestServer(t *testing.T) *httptest.Server {
	t.Helper()

	router := mux.NewRouter()
	routes.RegisterRoutes(router)
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	return server
}

func setAttestationState(t *testing.T, secret, nonce []byte, public tpm2.Public) {
	t.Helper()

	previous := flows.DatafromTpm
	flows.DatafromTpm = structs.DataFromTpm{
		Secret:             secret,
		FreshNonceForQuote: nonce,
		AKPublicArea:       public,
	}
	t.Cleanup(func() {
		flows.DatafromTpm = previous
	})
}

func makeTestAK(t *testing.T) (*rsa.PrivateKey, tpm2.Public) {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test AK: %v", err)
	}

	publicArea := tpm2.Public{
		Type:       tpm2.AlgRSA,
		NameAlg:    tpm2.AlgSHA256,
		Attributes: tpm2.FlagSign | tpm2.FlagRestricted | tpm2.FlagFixedTPM,
		RSAParameters: &tpm2.RSAParams{
			Sign:        &tpm2.SigScheme{Alg: tpm2.AlgRSASSA, Hash: tpm2.AlgSHA256},
			KeyBits:     uint16(privateKey.N.BitLen()),
			ExponentRaw: uint32(privateKey.E),
			ModulusRaw:  tpmutil.U16Bytes(privateKey.N.Bytes()),
		},
	}
	return privateKey, publicArea
}

func makeSignedTestQuote(t *testing.T, privateKey *rsa.PrivateKey, nonce, pcrs []byte) ([]byte, []byte) {
	t.Helper()

	pcrDigest := sha256.Sum256(pcrs)
	attestation := tpm2.AttestationData{
		Magic:     0xff544347,
		Type:      tpm2.TagAttestQuote,
		ExtraData: tpmutil.U16Bytes(nonce),
		AttestedQuoteInfo: &tpm2.QuoteInfo{
			PCRSelection: tpm2.PCRSelection{
				Hash: tpm2.AlgSHA256,
				PCRs: []int{0, 1},
			},
			PCRDigest: tpmutil.U16Bytes(pcrDigest[:]),
		},
	}
	quote, err := attestation.Encode()
	if err != nil {
		t.Fatalf("encode test quote: %v", err)
	}

	quoteDigest := sha256.Sum256(quote)
	signature, err := rsa.SignPKCS1v15(rand.Reader, privateKey, crypto.SHA256, quoteDigest[:])
	if err != nil {
		t.Fatalf("sign test quote: %v", err)
	}
	return quote, signature
}

func postJSON(t *testing.T, server *httptest.Server, path string, body io.Reader) *http.Response {
	t.Helper()

	response, err := http.Post(server.URL+path, "application/json", body)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	t.Cleanup(func() {
		response.Body.Close()
	})
	return response
}

func marshalJSON(t *testing.T, value any) *bytes.Reader {
	t.Helper()

	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return bytes.NewReader(encoded)
}

func TestVerifyingQuoteIntegration(t *testing.T) {
	server := newAttestationTestServer(t)
	privateKey, publicArea := makeTestAK(t)
	expectedNonce := []byte("server-challenge-123")
	pcrs := []byte("selected PCR values")
	setAttestationState(t, nil, expectedNonce, publicArea)

	tests := []struct {
		name        string
		quoteNonce  []byte
		sentPCRs    []byte
		alterSig    bool
		wantStatus  int
		wantSuccess bool
	}{
		{
			name:        "valid quote",
			quoteNonce:  expectedNonce,
			sentPCRs:    pcrs,
			wantStatus:  http.StatusOK,
			wantSuccess: true,
		},
		{
			name:       "wrong nonce",
			quoteNonce: []byte("different-challenge"),
			sentPCRs:   pcrs,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "PCR digest mismatch",
			quoteNonce: expectedNonce,
			sentPCRs:   []byte("modified PCR values"),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:        "invalid signature",
			quoteNonce:  expectedNonce,
			sentPCRs:    pcrs,
			alterSig:    true,
			wantStatus:  http.StatusUnauthorized,
			wantSuccess: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			quote, signature := makeSignedTestQuote(t, privateKey, test.quoteNonce, pcrs)
			if test.alterSig {
				signature = []byte{1, 2, 3}
			}
			request := structs.QuoteFromClient{
				Quote:          quote,
				PcrsFromClient: test.sentPCRs,
				QuoteSignature: signature,
			}

			response := postJSON(t, server, "/resultAttestation", marshalJSON(t, request))
			if response.StatusCode != test.wantStatus {
				t.Fatalf("status = %d, want %d", response.StatusCode, test.wantStatus)
			}

			if test.wantStatus == http.StatusOK {
				var authenticated bool
				if err := json.NewDecoder(response.Body).Decode(&authenticated); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if authenticated != test.wantSuccess {
					t.Fatalf("authenticated = %t, want %t", authenticated, test.wantSuccess)
				}
			}
		})
	}
}

func TestSecretCheckForAttestationIntegration(t *testing.T) {
	server := newAttestationTestServer(t)
	expectedSecret := []byte("credential-bound-secret")
	setAttestationState(t, expectedSecret, nil, tpm2.Public{})

	t.Run("valid secret returns nonce and PCR selection", func(t *testing.T) {
		request := structs.CheckSecret{Secret: expectedSecret}
		response := postJSON(t, server, "/secretCheckForAttestation", marshalJSON(t, request))
		if response.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusOK)
		}

		var attestation structs.Attest
		if err := json.NewDecoder(response.Body).Decode(&attestation); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if len(attestation.NonceForAttestation) != 20 {
			t.Fatalf("nonce length = %d, want 20", len(attestation.NonceForAttestation))
		}
		if len(attestation.PcrsToMakeQuote) == 0 {
			t.Fatal("expected a non-empty PCR selection")
		}
	})

	t.Run("invalid secret is rejected", func(t *testing.T) {
		request := structs.CheckSecret{Secret: []byte("incorrect-secret")}
		response := postJSON(t, server, "/secretCheckForAttestation", marshalJSON(t, request))
		if response.StatusCode != http.StatusUnauthorized {
			t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusUnauthorized)
		}
	})
}

func TestMalformedQuoteJSONIsRejected(t *testing.T) {
	server := newAttestationTestServer(t)
	response := postJSON(t, server, "/resultAttestation", bytes.NewBufferString(`{"Quote":`))

	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", response.StatusCode, http.StatusBadRequest)
	}
}
