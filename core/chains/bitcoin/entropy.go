package bitcoin

import "errors"

type Entropy struct {
	Bits      int
	Checksum  int
	WordCount int
	TotalBits int
}

var availableEntropies = []Entropy{
	{
		Bits:      128,
		Checksum:  4,
		WordCount: 12,
		TotalBits: 132,
	},
	{
		Bits:      160,
		Checksum:  5,
		WordCount: 15,
		TotalBits: 132,
	},
	{
		Bits:      192,
		Checksum:  6,
		WordCount: 18,
		TotalBits: 132,
	},
	{
		Bits:      224,
		Checksum:  7,
		WordCount: 21,
		TotalBits: 132,
	},
	{
		Bits:      256,
		Checksum:  8,
		WordCount: 24,
		TotalBits: 132,
	},
}

func NewEntropy(wordCount int) (Entropy, error) {
	for _, ent := range availableEntropies {
		if ent.WordCount == wordCount {
			return ent, nil
		}
	}
	return Entropy{}, errors.New("invalid word count")
}
