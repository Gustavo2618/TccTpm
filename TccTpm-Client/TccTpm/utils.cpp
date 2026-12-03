#include<iostream>
#include <chrono>
#include <fstream>
#include <iomanip>
#include <vector>
#include "utils.h"
#include "structs.h"

extern TpmData tpmdata;

namespace {
	struct TimingSample {
		std::string stage;
		double durationMs;
	};

	const char* timingFile = "attestation_timings.csv";
	std::string currentRunId;
	std::vector<TimingSample> currentTimingSamples;
}

void beginTimingRun()
{
	const auto now = std::chrono::system_clock::now().time_since_epoch();
	const auto runId = std::chrono::duration_cast<std::chrono::microseconds>(now).count();
	currentRunId = std::to_string(runId);
	currentTimingSamples.clear();
}

std::string currentTimingRunId()
{
	return currentRunId;
}

void recordTimingSample(const std::string& stage, std::chrono::steady_clock::duration duration)
{
	if (currentRunId.empty()) {
		std::cerr << ">>>Medicao nao inicializada; amostra nao registrada." << std::endl;
		return;
	}

	const double durationMs = std::chrono::duration<double, std::milli>(duration).count();
	currentTimingSamples.push_back({ stage, durationMs });
}

bool finishTimingRun(bool successful)
{
	if (!successful) {
		currentTimingSamples.clear();
		currentRunId.clear();
		return true;
	}

	std::ifstream existingFile(timingFile, std::ios::binary | std::ios::ate);
	const bool writeHeader = !existingFile || existingFile.tellg() == std::streampos(0);
	std::ofstream outputFile(timingFile, std::ios::out | std::ios::app);
	if (!outputFile) {
		std::cerr << ">>>Nao foi possivel abrir o arquivo de medicoes: " << timingFile << std::endl;
		return false;
	}

	if (writeHeader) {
		outputFile << "run_id,stage,duration_ms\n";
	}

	outputFile << std::fixed << std::setprecision(6);
	for (const TimingSample& sample : currentTimingSamples) {
		outputFile << currentRunId << ',' << sample.stage << ',' << sample.durationMs << '\n';
	}

	outputFile.flush();
	if (!outputFile) {
		std::cerr << ">>>Falha ao gravar as medicoes no arquivo: " << timingFile << std::endl;
		return false;
	}

	currentTimingSamples.clear();
	currentRunId.clear();
	std::cout << ">>>Medicoes adicionadas ao arquivo " << timingFile
		<< " no diretorio de execucao." << std::endl;
	return true;
}

int InitTpm()
{
	if (tpmdata.useSimulator)
	{
		if (!tpmdata.tcpDevice.Connect("127.0.0.1", 2321))
		{
			std::cerr << "Nao foi possivel fazer a conexao com o simulador tpm!\n";
			return -1;
		}
		tpmdata.tpm._SetDevice(tpmdata.tcpDevice);
		tpmdata.tcpDevice.PowerOff();
		tpmdata.tcpDevice.PowerOn();
		tpmdata.tpm.Startup(TpmCpp::TPM_SU::CLEAR);
		return 0;
	}
	if (!tpmdata.tbsDevice.Connect())
	{
		std::cerr << "Nao foi possivel fazer a conexao com o tpm via Hardware!\n";
		return -1;
	}
	tpmdata.tpm._SetDevice(tpmdata.tbsDevice);
	return 0;
}

void ShutDownTpm()
{
	if (!tpmdata.useSimulator) return;
	tpmdata.tpm.Shutdown(TpmCpp::TPM_SU::CLEAR);
	tpmdata.tcpDevice.PowerOff();
}
TpmCpp::ByteVec toByteVec(const std::shared_ptr<TpmCpp::TPMU_SIGNATURE>& ptr, size_t skipBytes) {
	// Tamanho total do objeto apontado
	size_t totalSize = sizeof(TpmCpp::TPMU_SIGNATURE);

	// Verificar se o número de bytes a pular é menor que o tamanho total
	if (skipBytes >= totalSize) {
		throw std::invalid_argument("O número de bytes a pular é maior ou igual ao tamanho do objeto.");
	}

	// Tamanho dos dados após pular os bytes
	size_t dataSize = totalSize - skipBytes;

	// Criar um ByteVec e ajustar o tamanho para dataSize
	TpmCpp::ByteVec byteVec(dataSize);

	// Copiar os dados para o ByteVec, começando após os bytes pulados
	std::memcpy(byteVec.data(), reinterpret_cast<const uint8_t*>(ptr.get()) + skipBytes, dataSize);

	return byteVec;
}
void printBytesHex(TpmCpp::ByteVec vec) {
	for (size_t i = 0; i < vec.size(); ++i) {
		printf("%02x ",vec[i]);
	}
	printf("\n\n");
}