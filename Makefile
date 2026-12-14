.PHONY: test vet build build-rpi64 build-rpi32 clean

LDFLAGS := -s -w

test:
	go test -race -v ./...

vet:
	go vet ./...

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/patch-vault ./cmd/patch-vault

# Raspberry Pi OS 64-bit (Pi 3/4/5/Zero 2W)
build-rpi64:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/patch-vault-linux-arm64 ./cmd/patch-vault

# Raspberry Pi OS 32-bit (ARMv7)
build-rpi32:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/patch-vault-linux-armv7 ./cmd/patch-vault

clean:
	rm -rf bin dist
