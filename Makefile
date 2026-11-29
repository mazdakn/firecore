build:
	go build -o bin/fabricate ./fabricate/cmd

static-check:
	go vet ./...
	golangci-lint run

test: static-check
	go test ./... -vet=all -race -cover -coverprofile=coverage.out

clean:
	rm -rf bin/

all: clean static-check test build
