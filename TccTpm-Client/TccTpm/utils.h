#pragma once

#include <chrono>
#include <Tpm2.h>
#include <string>

extern TpmCpp::Tpm2 tpm;
extern TpmCpp::TpmTbsDevice tbsDevice;
extern TpmCpp::TpmTcpDevice tcpDevice;
extern bool useSimulator;
void printBytesHex(TpmCpp::ByteVec vec);
int InitTpm();
void ShutDownTpm();
TpmCpp::ByteVec toByteVec(const std::shared_ptr<TpmCpp::TPMU_SIGNATURE>& ptr, size_t skipBytes);
void beginTimingRun();
std::string currentTimingRunId();
void recordTimingSample(const std::string& stage, std::chrono::steady_clock::duration duration);
bool finishTimingRun(bool successful);