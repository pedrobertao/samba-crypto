package interfaces

type Chain interface {
	GenerateMnemonic() (string, error)
	Balance() (string, error)
	PrivateKey() (string, error)
	Address() (string, error)
	Sign() (string, error)
}
