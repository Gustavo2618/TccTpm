
#include<curlpp/cURLpp.hpp>
#include<curlpp/Easy.hpp>
#include <curlpp/Options.hpp>
#include <curlpp/Infos.hpp>
#include <json/json.h>
#include <list>

#include "request.h"
#include "defines.h"
#include "utils.h"

namespace {
	bool uncertainCommunicationFailure = false;
}

bool hasUncertainCommunicationFailure()
{
	return uncertainCommunicationFailure;
}

std::string getProcessPhaseStr(ProcessPhase phase)
{
	switch (phase)
	{
	case INITIAL_CHALLENGE:
		return "http://localhost:8080/requestfirst";
	case PROVISIONING:
		return "http://localhost:8080/InitialCommunication";
	case SECRET_CHECK_FOR_ATTESTATION:
		return "http://localhost:8080/secretCheckForAttestation";
	case RESULT_ATTESTATION:
		return "http://localhost:8080/resultAttestation";
	
	default:
		return "Url Error";
	}
}

std::string makeRequest(ProcessPhase phase, std::string data, bool verbose = false)
{
	try {
		curlpp::Cleanup curlCleaner;
		curlpp::Easy httpRequest;
		std::ostringstream httpResponse;
		std::list<std::string> headers;
		headers.push_back("Content-Type: application/json");
		headers.push_back("Accept: application/json");
		const std::string timingRunId = currentTimingRunId();
		if (!timingRunId.empty()) {
			headers.push_back("X-Attestation-Run-ID: " + timingRunId);
		}
		httpRequest.setOpt(new curlpp::options::WriteStream(&httpResponse));
		httpRequest.setOpt(new curlpp::options::Url(getProcessPhaseStr(phase)));
		httpRequest.setOpt(new curlpp::options::PostFields(data));
		httpRequest.setOpt(new curlpp::options::PostFieldSize(static_cast<long>(data.size())));
		httpRequest.setOpt(new curlpp::options::HttpHeader(headers));
		httpRequest.setOpt(new curlpp::options::ConnectTimeout(5L));
		httpRequest.setOpt(new curlpp::options::Timeout(30L));
		if (verbose)
		{

			LOG("\t>>> Performing Request....");
		}

		httpRequest.perform();
		if (verbose)
		{
			LOG("\t>>> Request response: ");
		
		}

		return httpResponse.str();
			
	}
	catch (curlpp::LogicError& e)
	{
		uncertainCommunicationFailure = true;
		std::cout << e.what() << std::endl;
		return "Request Error";
	}
	catch (curlpp::RuntimeError& e)
	{
		uncertainCommunicationFailure = true;
		std::cout << e.what() << std::endl;
		return "Request Error";
	}
}