.PHONY: build setup run-kdc run-kcm test-login

build:
	go build -o bin/toykdc ./cmd/toykdc
	go build -o bin/toykcm ./cmd/toykcm
	go build -o bin/kinit ./cmd/kinit
	go build -o bin/klist ./cmd/klist
	go build -o bin/kdestroy ./cmd/kdestroy
	go build -o bin/toygss ./cmd/toygss

setup:
	chmod +x scripts/setup.sh
	./scripts/setup.sh

run-kcm:
	./bin/toykcm

run-kdc:
	./bin/toykdc
