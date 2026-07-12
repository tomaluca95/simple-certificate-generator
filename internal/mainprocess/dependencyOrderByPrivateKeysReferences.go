package mainprocess

import (
	"fmt"

	"github.com/tomaluca95/simple-certificate-generator/internal/types"
)

func dependencyOrderByPrivateKeysReferences(certs []types.CertConfig) ([]int, error) {
	privateKeyPathToIndex := make(map[string]int)
	for i, c := range certs {
		privateKeyPathToIndex[c.Options.PrivateKeyFilename] = i
	}

	inDegree := make([]int, len(certs))
	children := make([][]int, len(certs))

	for i, c := range certs {
		if c.Issuer != nil {
			if depIdx, ok := privateKeyPathToIndex[c.Issuer.PrivateKeyFilename]; ok {
				children[depIdx] = append(children[depIdx], i)
				inDegree[i]++
			}
		}
	}

	queue := []int{}
	for i := range certs {
		if inDegree[i] == 0 {
			queue = append(queue, i)
		}
	}

	result := []int{}
	for len(queue) > 0 {
		idx := queue[0]
		queue = queue[1:]
		result = append(result, idx)
		for _, child := range children[idx] {
			inDegree[child]--
			if inDegree[child] == 0 {
				queue = append(queue, child)
			}
		}
	}

	if len(result) != len(certs) {
		return nil, fmt.Errorf("circular dependency detected in certificate configuration")
	}

	return result, nil
}
