//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("mtr4win is a native Windows desktop application. Build with GOOS=windows; run the platform-independent tests with go test ./... .")
}
