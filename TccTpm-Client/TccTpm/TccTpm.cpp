

#include <iostream>
#include <Tpm2.h>
#include <cstdint>
#include <chrono>
#include <process.h>
#include <string>
#include <vector>
#include <Windows.h>
#include<json/json.h>

#include "utils.h"
#include "templates.h"
#include "Enum.h"
#include "keys.h"
#include "Encoders.h"
#include "jsonHandler.h"
#include "request.h"
#include "tpm.h"
#include "structs.h"
#include "communication.h"

TpmData tpmdata;

namespace {
	constexpr int attestationFailed = 1;
	constexpr int communicationUncertain = 2;

	int failureExitCode()
	{
		return hasUncertainCommunicationFailure() ? communicationUncertain : attestationFailed;
	}

	int runAttestation()
{
	const auto processStart = std::chrono::steady_clock::now();
	beginTimingRun();
	try {
	const auto tpmInitStart = std::chrono::steady_clock::now();
	const int tpmInitResult = InitTpm();
	recordTimingSample("tpm_initialize", std::chrono::steady_clock::now() - tpmInitStart);
	if (tpmInitResult != 0) {
		finishTimingRun(false);
		return std::cout << ">>>Falha ao inicializar TPM." << std::endl, attestationFailed;
	}
	std::cout << "Tpm inicializado!\n";
	
	//Processo de provisionamento de chaves
	std::cout << "\n>>>Iniciando o Processo de prova de posse das chaves!" <<std::endl;
	TccTpm::processProvisioning(tpmdata.ek, tpmdata.ekhandle, tpmdata.ak, tpmdata.akhandle, tpmdata.akResponse, tpmdata.ekpubContent, tpmdata.akpubContent);
	

	//Processo de Certificao de uma chave criada pelo tpm
	TccTpm::processCertify(tpmdata.akhandle, tpmdata.certify, tpmdata.certifyInfo, tpmdata.certifySignatureBytes);
	
	//Realizando primeira comunicao com servidor para a certificacao da chave de atestacao
	std::string responseProofOfPossetion = communicationProofOfPossetion();
	
	if (responseProofOfPossetion.empty() || responseProofOfPossetion == "Request Error")
	{
		return std::cout << ">>>Sem resposta do servidor..." << std::endl, failureExitCode();
	}
	std::cout << "\n>>>Processo de prova de posse terminado com sucesso!\n" << std::endl;

	//Verificando Secret enviado pelo servidor e rebendo secret para atestacao com o quote
	std::cout << ">>>Inicio do processo de challenge do cliente!" << std::endl;
	TccTpm::JsonResponseProofOfPossetion(responseProofOfPossetion);
	TpmCpp::ByteVec freshNonce = communicationSendRecoveredSecretForAttestation(tpmdata.credentialFromServer, tpmdata.secretFromServer);
	if (freshNonce.empty())
	{
		return std::cout << ">>>Falha ao obter nonce de atestacao." << std::endl, failureExitCode();
	}
	std::cout << "\n>>>FreshNonce: ";
	for (int i = 0; i < freshNonce.size(); i++)
	{
		printf("%02x", freshNonce[i]);
	}
	
	std::cout <<"\n\n>>>Servidor confirmou a identidade do cliente.\n" << std::endl;
	std::cout << ">>>Fim do processo de challenge!\n" << std::endl;

	std::cout << ">>>Inicio do processo de atestacao usando o quote!\n" << std::endl;
	//realizando quote
	TccTpm::processQuote(tpmdata.pcrsToMakeQuote, freshNonce, tpmdata.quoteForServer, tpmdata.encodedPCRS, tpmdata.encodedSignatureQuote);
	
	
	
	const bool attestationSucceeded = communicationSendQuoteForAttestation();
	if (attestationSucceeded)
	{
		std::cout << ">>>Fim do processo de atestacao utilizando quote cliente autenticado!" << std::endl;
	}
	else {
		std::cout << ">>>Fim do processo de atestacao utilizando quote cliente nao conseguiu se autenticar!" << std::endl;
	}

	ShutDownTpm();
	recordTimingSample("client_flow_total", std::chrono::steady_clock::now() - processStart);
	if (!finishTimingRun(attestationSucceeded)) {
		std::cerr << ">>>Atestacao bem-sucedida, mas nao foi possivel salvar as medicoes." << std::endl;
		return attestationFailed;
	}
	return attestationSucceeded ? 0 : failureExitCode();
	}
	catch (const std::exception& ex) {
		std::cout << ">>>Excecao na execucao do cliente: " << ex.what() << std::endl;
		return failureExitCode();
	}
	catch (...) {
		std::cout << ">>>Excecao desconhecida na execucao do cliente." << std::endl;
		return failureExitCode();
	}
}

	int runBatch()
	{
		std::vector<wchar_t> executablePath(32768);
		const DWORD length = GetModuleFileNameW(nullptr, executablePath.data(),
			static_cast<DWORD>(executablePath.size()));
		if (length == 0 || length >= executablePath.size()) {
			std::cerr << ">>>Nao foi possivel obter o caminho do cliente." << std::endl;
			return attestationFailed;
		}

		const wchar_t* arguments[] = { executablePath.data(), nullptr };
		int succeeded = 0;
		int failed = 0;
		constexpr int attempts = 100;
		for (int attempt = 1; attempt <= attempts; ++attempt) {
			std::cout << "\n>>>Iniciando atestacao " << attempt << " de " << attempts << "." << std::endl;
			const intptr_t result = _wspawnv(_P_WAIT, executablePath.data(), arguments);
			if (result == 0) {
				++succeeded;
				std::cout << ">>>Atestacao " << attempt << " concluida com sucesso." << std::endl;
			}
			else {
				++failed;
				std::cerr << ">>>Atestacao " << attempt << " falhou (codigo " << result << ")." << std::endl;
				if (result != attestationFailed) {
					std::cerr << ">>>Lote interrompido: houve falha ao iniciar o processo ou o estado da execucao anterior e incerto." << std::endl;
					std::cerr << ">>>Concluidas: " << succeeded << " com sucesso e " << failed << " com falha." << std::endl;
					return attestationFailed;
				}
			}
		}

		std::cout << "\n>>>Lote concluido: " << succeeded << " com sucesso e "
			<< failed << " com falha." << std::endl;
		return failed == 0 ? 0 : attestationFailed;
	}
}

int main(int argc, char* argv[])
{
	if (argc == 1) {
		return runAttestation();
	}
	if (argc == 2 && std::string(argv[1]) == "--100") {
		return runBatch();
	}
	std::cerr << ">>>Uso: TccTpm.exe [--100]" << std::endl;
	return attestationFailed;
}

