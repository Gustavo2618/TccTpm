# TccTpm

TPM attestation proof-of-concept project composed of:

- A C++ client that uses TPM operations to generate attestation artifacts.
- A Go server that validates proof-of-possession and quote-based attestation.

This repository appears to be part of a Computer Science capstone project.

## Repository Structure

- TccTpm-Client: C++ TPM client solution and source files.
- TccTpm-Servidor: Go HTTP server that handles attestation flows.

## Architecture Overview

1. The client initializes TPM resources and creates attestation-related material (EK, AK, certify info, signatures).
2. The client sends proof-of-possession data to the server.
3. The server validates and returns challenge material.
4. The client recovers and returns the secret.
5. The server validates the secret and sends a nonce plus PCR selection.
6. The client generates a quote using the received nonce and sends quote + signature + PCR data.
7. The server validates nonce, PCR digest, and quote signature.

## Requirements

### Common

- Windows environment (recommended for current client setup).
- TPM 2.0 available on the machine running the client.

### Server (Go)

- Go 1.22.2 or newer.
- Go modules enabled (default in modern Go versions).

### Client (C++)

- Visual Studio with C++ workload and MSBuild available.
- MSVC toolset compatible with the solution configuration (currently v145 in project settings).
- NuGet package restore enabled in Visual Studio.
- Gray.TSS.CPP-v142 package (already declared in packages.config).
- vcpkg integrated with MSBuild (or equivalent include/lib configuration).
- Additional C++ dependencies available in your build environment:
	- curlpp/libcurl
	- jsoncpp

Note: base64 support in the client is currently implemented with Windows CryptoAPI (`Crypt32`).

## Build and Run

### 1) Start the server

From TccTpm-Servidor:

```powershell
go mod tidy
go run .
```

Expected log:

- Server is Running....
- Listening on port 8080.

If startup fails with `bind ... :8080`, another process is already using the port.

### 2) Build and run the client

Open TccTpm-Client/TccTpm.sln in Visual Studio.

Steps:

1. Restore NuGet packages for the solution.
2. Install required vcpkg packages:

```powershell
vcpkg install jsoncpp:x64-windows curlpp:x64-windows
```

3. Select x64 (recommended) and Debug or Release.
4. Build the TccTpm project.
5. Run the executable.

Or build from terminal with MSBuild:

```powershell
& "C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe" .\TccTpm.sln /t:Build /p:Configuration=Debug /p:Platform=x64 /m
```

Expected client binary:

- `TccTpm-Client/x64/Debug/TccTpm.exe`

Run from terminal:

```powershell
Set-Location .\x64\Debug
.\TccTpm.exe
```

The client is configured to call the local server at http://localhost:8080.

## HTTP Endpoints

- POST /InitialCommunication
	- Receives proof-of-possession payload.
	- Returns challenge data for credential activation.

- POST /secretCheckForAttestation
	- Receives recovered secret from the client.
	- Validates secret and returns nonce + PCR list for quote attestation.

- POST /resultAttestation
	- Receives quote, quote signature, and PCR values.
	- Validates attestation and returns authentication result.

## Validation Checklist

Use this checklist to validate a successful local run:

1. Server starts with no errors on port 8080.
2. Client completes provisioning/proof-of-possession stage.
3. Server accepts recovered secret and sends nonce.
4. Client sends quote and PCR data.
5. Server logs successful nonce/PCR/signature verification.
6. Final client output indicates authenticated attestation flow.

## Current Validation Status

Latest validated state in this repository:

1. Server build and startup are successful.
2. Client build is successful in `Debug|x64`.
3. `ActivateCredential` input handling in the client was updated to decode `TPM2B_ENCRYPTED_SECRET` before TPM command execution.
4. HTTP and JSON error handling were tightened in both client and server to avoid silent failures.
5. End-to-end attestation still depends on server availability (`localhost:8080`) and TPM environment state.

## Execution-Time Measurements

The client records timing samples in `attestation_timings.csv` in its process working directory after a successful attestation. The file is appended to across runs and contains:

- `run_id`: identifier for one client execution.
- `stage`: measured TPM operation, client/server HTTP round trip, or total client flow.
- `duration_ms`: elapsed time in milliseconds, measured with a monotonic clock.

The HTTP round-trip measurements include network and server processing time as observed by the client. `client_flow_total` includes the complete client flow, including console output. Failed or rejected attestations are not added to the CSV.

To run 100 sequential attestation attempts, start the server and run the client with:

```powershell
.\TccTpm.exe --100
```

Run this command from the directory in which the client should save its CSV. The client starts a separate process for each attempt and waits for it to exit before starting the next. Confirmed failures are counted and the batch continues; the final exit code is nonzero if any attempt failed. If a communication failure or unexpected process exit leaves the previous request's status uncertain, the batch stops rather than risk overlapping server operations. Run only one client batch at a time: the server does not isolate simultaneous attestation flows. Without `--100`, the client performs one attestation as before.

The server records handler durations in `attestation_server_timings.csv` in its process working directory. It records `server_proof_of_possession`, `server_secret_check`, and `server_quote_verification`. Each sample uses the same `run_id` sent by the client in the `X-Attestation-Run-ID` HTTP header. Server samples include request decoding, handler processing and logging, and response writing. Requests without this header, including the synthetic integration tests, are not recorded.

For the thesis, collect at least 30 successful, sequential runs using the same TPM and environment. Do not mix hardware TPM and simulator results. For each stage, calculate the sample mean `x_bar`, sample standard deviation `s`, and the 95% confidence interval:

`x_bar +/- t(0.975, n-1) * s / sqrt(n)`

For server-side analysis, retain only the `run_id` values that appear in the client's CSV, because the server also records requests from failed runs. For 30 samples, `t(0.975, 29)` is approximately `2.045`. Report the environment and distinguish TPM-command, server-handler, and HTTP round-trip durations.

### Mapeamento das medições

Os identificadores do CSV permanecem em inglês para preservar a compatibilidade com os registros existentes.

| Identificador (`stage`) | Descrição |
| --- | --- |
| `tpm_initialize` | Inicialização da comunicação com o TPM. |
| `ek_create_primary` | Criação da chave EK. |
| `ak_create` | Criação da chave AK. |
| `ak_load` | Carregamento da chave AK. |
| `ak_certify` | Execução do comando de certificação da AK. |
| `activate_credential` | Execução do comando de ativação da credencial. |
| `pcr_read` | Leitura dos PCRs selecionados. |
| `quote_generate` | Geração do quote pelo TPM. |
| `http_proof_of_possession_round_trip` | Ida e volta da requisição de prova de posse. |
| `http_secret_check_round_trip` | Ida e volta da requisição de verificação do segredo. |
| `http_quote_verification_round_trip` | Ida e volta da requisição de verificação do quote. |
| `client_flow_total` | Duração total do fluxo do cliente, incluindo mensagens no console. |
| `server_proof_of_possession` | Processamento da prova de posse no servidor. |
| `server_secret_check` | Processamento da verificação do segredo no servidor. |
| `server_quote_verification` | Processamento da verificação do quote no servidor. |

## Troubleshooting

- Build fails in client due to missing props/package:
	- Ensure NuGet restore was executed in Visual Studio.
	- Confirm the Gray.TSS.CPP-v142 package path exists under TccTpm-Client/packages.

- Build fails with missing headers (`json/json.h`, `curlpp/cURLpp.hpp`):
	- Install required packages with `vcpkg install jsoncpp:x64-windows curlpp:x64-windows`.
	- Confirm vcpkg integration with MSBuild is enabled.

- Build fails with many errors in Gray.TSS headers (`UINT16`, `UINT32`, `ByteVec`):
	- Verify `WIN32` is defined for the x64 client build configuration.

- Client cannot reach server:
	- Confirm the server is running on localhost:8080.
	- If startup shows `bind ... :8080`, stop the process already using port 8080 or run the server on another port.
	- Ensure firewall rules are not blocking local connections.

- Client shows stage success but request failed:
	- If output contains `Request Error` or `Failed to connect to localhost port 8080`, treat the run as failed.
	- Check server status first, then rerun client.

- TPM-related failures:
	- Confirm TPM is enabled in BIOS/UEFI.
	- Verify your environment supports the TPM commands used by the project.

- Server concurrency limitations:
	- Current implementation keeps attestation state in a shared global variable.
	- For reliable behavior, run one client attestation flow at a time.

## Quick Checks

Use these commands to diagnose common local failures quickly.

### Check port 8080 usage (PowerShell)

```powershell
Get-NetTCPConnection -LocalPort 8080 -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess
Get-Process -Id <PID>
```

### Build server and client

```powershell
Set-Location .\TccTpm-Servidor
go build ./...

Set-Location ..\TccTpm-Client
& "C:\Program Files\Microsoft Visual Studio\18\Community\MSBuild\Current\Bin\MSBuild.exe" .\TccTpm.sln /t:Build /p:Configuration=Debug /p:Platform=x64 /m /v:minimal
```

## Notes

- Current endpoint names and flow labels are kept as implemented in the source code.
- The project includes some Portuguese log messages and identifiers inherited from implementation.
