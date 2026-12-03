package routes

import (
	"TccTpm/controllers"
	"TccTpm/metrics"

	// "github.com/google/go-tpm/legacy/tpm2"
	"github.com/gorilla/mux"
)

func RegisterRoutes(router *mux.Router) {

	router.HandleFunc("/InitialCommunication", metrics.Measure("server_proof_of_possession", controllers.InitialCommunication)).Methods("POST")
	router.HandleFunc("/secretCheckForAttestation", metrics.Measure("server_secret_check", controllers.SecretCheckForAttestation)).Methods("POST")
	router.HandleFunc("/resultAttestation", metrics.Measure("server_quote_verification", controllers.VerifyingQuote)).Methods("POST")
}
