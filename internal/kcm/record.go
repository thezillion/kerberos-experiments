package kcm

import (
	"encoding/json"
	"fmt"
)

// Record stores KCM payload: MIT ccache bytes plus optional login secret for client reuse.
type Record struct {
	Principal string `json:"principal"`
	Realm     string `json:"realm"`
	Password  string `json:"password,omitempty"`
	CCache    []byte `json:"ccache"`
}

func MarshalRecord(r Record) ([]byte, error) {
	return json.Marshal(r)
}

func UnmarshalRecord(b []byte) (Record, error) {
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("kcm record: %w", err)
	}
	return r, nil
}
