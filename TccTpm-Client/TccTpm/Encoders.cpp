
#include <iostream>
#include "Encoders.h"
#include <windows.h>
#include <wincrypt.h>
#include "Defines.h"
#include "utils.h"
#include "Enum.h"

#pragma comment(lib, "Crypt32.lib")

std::string base64Encode(const TpmCpp::ByteVec data, bool removeLines)
{
	if (data.empty()) {
		return "";
	}

	DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
	DWORD outputLen = 0;
	if (!CryptBinaryToStringA(data.data(), static_cast<DWORD>(data.size()), flags, nullptr, &outputLen)) {
		return "";
	}

	std::string encoded(outputLen, '\0');
	if (!CryptBinaryToStringA(data.data(), static_cast<DWORD>(data.size()), flags, &encoded[0], &outputLen)) {
		return "";
	}

	if (!encoded.empty() && encoded.back() == '\0') {
		encoded.pop_back();
	}
	return encoded;
}

TpmCpp::ByteVec base64Decode(const std::string& encodedData)
{
	if (encodedData.empty()) {
		return {};
	}

	DWORD outputLen = 0;
	if (!CryptStringToBinaryA(encodedData.c_str(), static_cast<DWORD>(encodedData.size()), CRYPT_STRING_BASE64, nullptr, &outputLen, nullptr, nullptr)) {
		return {};
	}

	TpmCpp::ByteVec decoded(outputLen);
	if (!CryptStringToBinaryA(encodedData.c_str(), static_cast<DWORD>(encodedData.size()), CRYPT_STRING_BASE64, decoded.data(), &outputLen, nullptr, nullptr)) {
		return {};
	}

	decoded.resize(outputLen);
	return decoded;
}