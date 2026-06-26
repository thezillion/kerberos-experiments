package ccache

import (
	"os"
	"testing"

	"github.com/jcmturner/gokrb5/v8/credentials"
)

func TestUnmarshalGeneratedCache(t *testing.T) {
	path := os.Getenv("TOYKERB_TEST_CCACHE")
	if path == "" {
		t.Skip("set TOYKERB_TEST_CCACHE to a ccache file path")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	cc := &credentials.CCache{}
	if err := cc.Unmarshal(raw); err != nil {
		t.Fatalf("unmarshal: %v (len=%d)", err, len(raw))
	}
}
