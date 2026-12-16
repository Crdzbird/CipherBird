#!/usr/bin/env bash
# Installs the Go module of this checkout's HEAD commit into a new project, as
# `go get` does, and builds and runs a program with it: no engine is built, no
# build tag and no cgo flag is set. Then the same with a vendor folder. The
# repository's GitHub address is redirected to this checkout, so the go command
# packs the module itself, with the files it would give a consumer.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODULE="github.com/Crdzbird/CipherBird/bridge/bindings/go/v2"
die() { echo "ERROR: $*" >&2; exit 1; }
native() { if command -v cygpath > /dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }

WORK="$(mktemp -d)"
trap 'GOMODCACHE="$(native "$WORK/mod")" go clean -modcache; rm -rf "$WORK"' EXIT
unset CGO_CFLAGS CGO_LDFLAGS DYLD_LIBRARY_PATH LD_LIBRARY_PATH
repo="$(native "$ROOT")"
GOMODCACHE="$(native "$WORK/mod")"
export GOMODCACHE GOFLAGS=""
export GOPROXY=direct GONOSUMDB="github.com/Crdzbird/*" GOPRIVATE="github.com/Crdzbird/*"
export GIT_CONFIG_COUNT=2
export GIT_CONFIG_KEY_0="url.file:///${repo#/}.insteadOf" GIT_CONFIG_VALUE_0="https://github.com/Crdzbird/CipherBird"
export GIT_CONFIG_KEY_1="safe.directory" GIT_CONFIG_VALUE_1="*"

mkdir "$WORK/app"
cd "$WORK/app"
cat > main.go <<'GO'
package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log"

	"github.com/Crdzbird/CipherBird/bridge/bindings/go/v2/cipherbird"
)

func main() {
	if err := cipherbird.Init(); err != nil {
		log.Fatal(err)
	}
	digest, err := cipherbird.SHA256([]byte("abc"))
	if err != nil {
		log.Fatal(err)
	}
	key, err := cipherbird.SymKeygen()
	if err != nil {
		log.Fatal(err)
	}
	sealed, err := cipherbird.XChaCha20Encrypt([]byte("hello"), key, nil)
	if err != nil {
		log.Fatal(err)
	}
	opened, err := cipherbird.XChaCha20Decrypt(sealed, key, nil)
	if err != nil || !bytes.Equal(opened, []byte("hello")) {
		log.Fatal("round trip failed: ", err)
	}
	fmt.Println(hex.EncodeToString(digest))
}
GO
WANT=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
run() {
    local got
    go build "$@" -o "app$(go env GOEXE)" .
    got="$("./app$(go env GOEXE)" | tr -d '\r')"
    [[ "$got" == "$WANT" ]] || die "the program printed '$got'"
}

go mod init example.test/app > /dev/null 2>&1
go get "$MODULE/cipherbird@$(git -C "$ROOT" rev-parse HEAD)"
grep -q "$MODULE v" go.mod || die "go.mod does not require the module"
[[ -f "$(go list -m -f '{{.Dir}}' "$MODULE")/LICENSE" ]] || die "the module carries no LICENSE"
run
echo "installed and run: $(go list -m "$MODULE")"
case "$(uname -s)" in
    Darwin) libraries="$(otool -L app)" ;;
    Linux) libraries="$(ldd app)" ;;
    *) libraries="" ;;
esac
if grep -qi cipherbird <<< "$libraries"; then die "the program needs a CipherBird library at run time"; fi
go mod vendor
run -mod=vendor
echo "vendored and run"
