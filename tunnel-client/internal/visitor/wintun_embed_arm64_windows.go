//go:build windows && arm64

package visitor

import _ "embed"

// Official WireGuard WinTUN 0.14.1 dll (https://www.wintun.net/builds/wintun-0.14.1.zip).
// sha256: f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80
//
//go:embed wintun/wintun-arm64.dll
var embeddedWintunDLL []byte
