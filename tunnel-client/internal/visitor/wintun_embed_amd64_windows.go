//go:build windows && amd64

package visitor

import _ "embed"

// Official WireGuard WinTUN 0.14.1 dll (https://www.wintun.net/builds/wintun-0.14.1.zip).
// sha256: e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce
//
//go:embed wintun/wintun-amd64.dll
var embeddedWintunDLL []byte
