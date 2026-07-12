package types_test

import (
	"testing"

	"github.com/tomaluca95/simple-certificate-generator/internal/types"
)

func TestStdLogger_Debug(t *testing.T) {
	l := &types.StdLogger{}
	l.Debug("msg=%q val=%d", "test", 42)
}
