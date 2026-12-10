package main

import (
	"crypto/rsa"
	"fmt"
)

func main() {
	var k *rsa.PrivateKey
	fmt.Println(k == nil)
}
