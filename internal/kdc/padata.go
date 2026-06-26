package kdc

import (
	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/types"
)

func paGet(pas types.PADataSequence, patype int32) (types.PAData, bool) {
	for _, pa := range pas {
		if pa.PADataType == patype {
			return pa, true
		}
	}
	return types.PAData{}, false
}

func newETypeInfo2(etype int32) ([]byte, error) {
	info := types.ETypeInfo2{{EType: etype}}
	return asn1.Marshal(info)
}

func unmarshalPAEncTS(b []byte) (types.PAEncTSEnc, error) {
	var ts types.PAEncTSEnc
	err := ts.Unmarshal(b)
	return ts, err
}
