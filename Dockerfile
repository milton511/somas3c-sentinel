# syntax=docker/dockerfile:1

# ---------- Stage 1: build ----------
FROM golang:1.26 AS build
ENV GOTOOLCHAIN=auto

WORKDIR /src

# Cache module downloads separately from source changes.
COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Build the admin CLI into a stable output path.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sentinel-admin ./cmd/sentinel-admin

# ---------- Stage 2: runtime ----------
RUN go install github.com/hahwul/dalfox/v2@latest
RUN go install github.com/projectdiscovery/httpx/cmd/httpx@latest
RUN go install github.com/ffuf/ffuf/v2@latest
RUN go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
FROM debian:bookworm-slim

# nmap (scanning), git (SecLists clone), ca-certificates (TLS verification).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nmap \
        sqlmap \
        git \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Wordlists used by the ffuf adapter.
RUN git clone --depth 1 https://github.com/danielmiessler/SecLists /usr/share/seclists

# Sentinel admin binary.
COPY --from=build /out/sentinel-admin /usr/local/bin/sentinel-admin
COPY --from=build /go/bin/dalfox /usr/local/bin/dalfox
COPY --from=build /go/bin/httpx /usr/local/bin/httpx
COPY --from=build /go/bin/ffuf /usr/local/bin/ffuf
COPY --from=build /go/bin/nuclei /usr/local/bin/nuclei

# Data and engagement working directories.
RUN mkdir -p /data /engagements

WORKDIR /data

ENTRYPOINT ["sentinel-admin"]
