.PHONY: build test run

build:
	go build -o mdnsmap ./cmd/mdnsmap

test:
	go test ./...

run:
	go run ./cmd/mdnsmap -cidr 0.0.0.0/0 -ports 1-65535 -timeout 5s
