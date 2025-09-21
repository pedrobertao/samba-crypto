package main

import (
	"fmt"

	"github.com/pedrobertao/samba-crypto/core/chains/bitcoin"
)

func main() {
	btc := bitcoin.Bitcoin{}
	m, err := btc.GenerateMnemonic("seed-example", 24)
	fmt.Println("Mnemonic", m, err)
	pk, err := btc.Privakey()
	fmt.Println("PK", pk, err)
	address, err := btc.Address()
	fmt.Println("ADDRESS", address, err)
}
