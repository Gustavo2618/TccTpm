#include "communication.h"
#include "structs.h"
#include "request.h"
#include "json/json.h"
#include "tpm.h"
#include <algorithm>
#include <cctype>

extern TpmData tpmdata;
std::string communicationProofOfPossetion() {
	std::cout << "\n>>>Dados da prova de posse encodados para enviar ao servidor: " << std::endl;
	std::string certifySignature = base64Encode(tpmdata.rawDataSignature, true);
	std::string proofOfPossetion = JsonSendProofOfPossetion(tpmdata.ekpubContent, tpmdata.akpubContent, tpmdata.certifyInfo, certifySignature);
	std::cout << "\n" + proofOfPossetion << std::endl;
	std::string initialChallengeResponse = makeRequest(ProcessPhase::PROVISIONING, proofOfPossetion, false);
	return initialChallengeResponse;
}

TpmCpp::ByteVec communicationSendRecoveredSecretForAttestation(std::string& credentialFromServer, std::string& secretFromServer) {
	TpmCpp::ByteVec recoveredSecret = TccTpm::processActivateCredential(credentialFromServer, secretFromServer);
	if (recoveredSecret.empty()) {
		std::cout << ">>>Falha ao recuperar o segredo para atestacao." << std::endl;
		return {};
	}
	std::cout << std::endl << std::endl;
	std::string secretToSend = base64Encode(recoveredSecret,true);
	std::cout << ">>>Secret encodado para enviar ao servidor: " + secretToSend << std::endl;
	std::string jsonSecret = JsonSendRecoveredSecret(secretToSend);
	std::cout << "\n" + jsonSecret << std::endl;
	std::string responseSecretFromServer = makeRequest(ProcessPhase::SECRET_CHECK_FOR_ATTESTATION, jsonSecret, false);
	if (responseSecretFromServer.empty() || responseSecretFromServer == "Request Error") {
		std::cout << ">>>Sem resposta valida do servidor para o secret de atestacao." << std::endl;
		return {};
	}

	//recebendo o Json com o novo nonce para atesta��o
	std::string newNonceJsonFromServerForAttestation = TccTpm::JsonResponseRecoveredSecret(responseSecretFromServer);
	if (newNonceJsonFromServerForAttestation.empty()) {
		std::cout << ">>>Nonce vazio recebido do servidor." << std::endl;
		return {};
	}
	TpmCpp::ByteVec newNonceFromServerForAttestationBytes = base64Decode(newNonceJsonFromServerForAttestation);
	TpmCpp::ByteVec newNonce;
	
	for (int k = 0; k < newNonceFromServerForAttestationBytes.size(); k++) {
		newNonce.push_back(newNonceFromServerForAttestationBytes[k]);
	}
	return newNonce;
}
bool communicationSendQuoteForAttestation() {
	std::string jsonQuoteToSend = JsonSendQuote(tpmdata.quoteForServer, tpmdata.encodedPCRS, tpmdata.encodedSignatureQuote);
	std::cout << "\n>>>Quote e pcrs encodados que vao para o servidor: " + jsonQuoteToSend << std::endl;
	std::string responseQuoteFromServer = makeRequest(ProcessPhase::RESULT_ATTESTATION, jsonQuoteToSend, false);
	responseQuoteFromServer.erase(std::remove_if(responseQuoteFromServer.begin(), responseQuoteFromServer.end(), [](unsigned char ch) {
		return std::isspace(ch) != 0;
	}), responseQuoteFromServer.end());

	Json::Value jsonResponse;
	Json::Reader reader;
	if (reader.parse(responseQuoteFromServer, jsonResponse) && jsonResponse.isBool()) {
		return jsonResponse.asBool();
	}

	return responseQuoteFromServer == "true";
}