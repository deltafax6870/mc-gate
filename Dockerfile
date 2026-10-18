FROM golang:1.26-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -o /mcgate ./cmd/mcgate

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iproute2 wireguard-tools nftables && rm -rf /var/lib/apt/lists/*
COPY --from=build /mcgate /app/mcgate
COPY LICENSE THIRD_PARTY.md /usr/share/doc/mcgate/
COPY licenses/ /usr/share/doc/mcgate/licenses/
ENTRYPOINT ["/app/mcgate"]
