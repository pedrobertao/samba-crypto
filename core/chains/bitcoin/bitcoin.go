package bitcoin

import (
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/tyler-smith/go-bip39"
)

type Bitcoin struct {
	Mnemonic   string
	Passphrase string
}

// var _ interfaces.Chain = (*Bitcoin)(nil)

type BitcoinWalletInfo struct {
	Index      uint32
	PrivateKey *btcec.PrivateKey
	PublicKey  *btcec.PublicKey
	WIF        *btcutil.WIF
	P2PKH      string
	P2WPKH     string
}

// Derive key using BIP44 path: m/44'/0'/0'/0/0
// m/44' - BIP44 -> 44
// /0' - Bitcoin coin type -> 0
// /0' - Account 0 -> 0
// /0 - External chain (receiving addresses) -> 0
// /0 - First address -> 0,1,2,3
const BIP44_PATH uint32 = 44
const BITCOIN_TYPE_PATH uint32 = 0
const ACCOUNT_PATH uint32 = 0
const EXTERNAL_CHAIN_PATH uint32 = 0
const salt string = "some-salt"

// GenerateMnemonic implements interfaces.Chain.
func (b *Bitcoin) GenerateMnemonic(passphrase string, wordCount int) (string, error) {
	ent, err := NewEntropy(wordCount)
	if err != nil {
		return "", err
	}

	bEnt, err := bip39.NewEntropy(ent.Bits) // 256 bits = 24 words
	if err != nil {
		return "", err
	}

	mnemonic, err := bip39.NewMnemonic(bEnt)
	if err != nil {
		return "", err
	}

	if !bip39.IsMnemonicValid(mnemonic) {
		return "", err
	}
	b.Mnemonic = mnemonic
	b.Passphrase = passphrase
	return mnemonic, nil

}

func (b *Bitcoin) genWallet(accountIndex uint32) (*BitcoinWalletInfo, error) {
	// Optional passphrase (empty string if no passphrase)
	password := b.Passphrase + salt

	// Generate seed from mnemonic
	seed := bip39.NewSeed(b.Mnemonic, password)

	// Create master key from seed
	masterKey, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		return nil, err
	}

	// m/44'
	key44, err := masterKey.Derive(hdkeychain.HardenedKeyStart + BIP44_PATH)
	if err != nil {
		return nil, err
	}

	// m/44'/0'
	key0, err := key44.Derive(hdkeychain.HardenedKeyStart + BITCOIN_TYPE_PATH)
	if err != nil {
		return nil, err
	}

	// m/44'/0'/0'
	key0Account, err := key0.Derive(hdkeychain.HardenedKeyStart + ACCOUNT_PATH)
	if err != nil {
		return nil, err
	}

	// m/44'/0'/0'/0
	keyExternal, err := key0Account.Derive(EXTERNAL_CHAIN_PATH)
	if err != nil {
		return nil, err
	}

	// m/44'/0'/0'/0/0
	key, err := keyExternal.Derive(accountIndex)
	if err != nil {
		return nil, err
	}

	// Get the private key
	privateKey, err := key.ECPrivKey()
	if err != nil {
		return nil, err
	}

	// Get the public key
	publicKey := privateKey.PubKey()

	// Create WIF
	wif, err := btcutil.NewWIF(privateKey, &chaincfg.MainNetParams, true)
	if err != nil {
		return nil, err
	}

	// Create different address types
	pubKeyHash := btcutil.Hash160(publicKey.SerializeCompressed())

	// P2PKH Address (Legacy)
	p2pkhAddr, err := btcutil.NewAddressPubKeyHash(pubKeyHash, &chaincfg.MainNetParams)
	if err != nil {
		return nil, err
	}

	// P2WPKH Address (Native SegWit)
	p2wpkhAddr, err := btcutil.NewAddressWitnessPubKeyHash(pubKeyHash, &chaincfg.MainNetParams)
	if err != nil {
		return nil, err
	}

	walletInfo := &BitcoinWalletInfo{
		Index:      accountIndex,
		PrivateKey: privateKey,
		PublicKey:  publicKey,
		WIF:        wif,
		P2PKH:      p2pkhAddr.EncodeAddress(),
		P2WPKH:     p2wpkhAddr.EncodeAddress(),
	}

	return walletInfo, nil
}

// Privakey implements interfaces.Chain.
func (b *Bitcoin) Privakey() (string, error) {
	wallet, err := b.genWallet(0)
	if err != nil {
		return "", err
	}

	return wallet.WIF.String(), nil

}

// Address implements interfaces.Chain.
func (b *Bitcoin) Address() (string, error) {
	wallet, err := b.genWallet(0)
	if err != nil {
		return "", err
	}

	return wallet.P2WPKH, nil
}

// Sign implements interfaces.Chain.
func (b *Bitcoin) Sign() (string, error) {

	return "", nil
}
