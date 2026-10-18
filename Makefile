.PHONY: build test client
build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -o bin/mcgate ./cmd/mcgate
test:
	go test -race ./...
	go vet ./...
client:
	python3 client/build.py
