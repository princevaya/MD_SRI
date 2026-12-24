# Installation Guide

## Prerequisites

- **Go**: `1.24` or newer (verified with `go1.26.4`)
- **Docker** (optional, for containerized deployment)

## Build from Source

```bash
git clone https://github.com/princevaya/MD_SRI.git
cd MD_SRI
cp .env.example .env
go mod download
CGO_ENABLED=0 go build -ldflags="-w -s" -o mdsri ./cmd
```

On Windows PowerShell:

```powershell
git clone https://github.com/princevaya/MD_SRI.git
Set-Location MD_SRI
Copy-Item .env.example .env
go mod download
go build -ldflags="-w -s" -o mdsri.exe ./cmd
```

Verify the binary:

```bash
./mdsri version
```

## Run with Docker

```bash
docker compose up --build -d
```

Or build and run directly:

```bash
docker build -t mdsri-engine:local .
docker run --rm -p 9091:9091 -e API_TOKEN=change-me mdsri-engine:local
```
