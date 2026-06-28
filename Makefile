BINARY := shinobi
PKG    := ./cmd/shinobi

.PHONY: build install test vet clean

build:
	go build -o $(BINARY) $(PKG)

install:
	go install $(PKG)

test:
	go test ./...

vet:
	go vet ./...

clean:
	rm -f $(BINARY)
