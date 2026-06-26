package clientutil

import (
	"crypto"
	"crypto/tls"
	"fmt"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/jcmturner/gokrb5/v8/credentials"
	krbcrypto "github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/princemathew/kerberos-experiments/internal/ccache"
	"github.com/princemathew/kerberos-experiments/internal/kcm"
	"github.com/princemathew/kerberos-experiments/internal/pkinit"
)

func LoginPassword(principal, realm, password string) error {
	cfg, err := LoadKrb5Config()
	if err != nil {
		return err
	}
	if realm == "" {
		realm = cfg.LibDefaults.DefaultRealm
	}
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, principal)
	asRep, err := doASExchange(cfg, realm, cname, password, nil)
	if err != nil {
		return err
	}
	store, err := ccache.NewFromASRep(cname, realm, asRep)
	if err != nil {
		return err
	}
	return putKCM(store, principal, realm, password)
}

func LoginPKINIT(principal, realm, password, certFile, keyFile string) error {
	cfg, err := LoadKrb5Config()
	if err != nil {
		return err
	}
	if realm == "" {
		realm = cfg.LibDefaults.DefaultRealm
	}
	cname := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, principal)
	certDER, err := loadCertDER(certFile)
	if err != nil {
		return err
	}
	signer, err := loadSigner(certFile, keyFile)
	if err != nil {
		return err
	}
	asRep, err := doASExchange(cfg, realm, cname, password, &pkinitBundle{certDER: certDER, signer: signer})
	if err != nil {
		return err
	}
	store, err := ccache.NewFromASRep(cname, realm, asRep)
	if err != nil {
		return err
	}
	return putKCM(store, principal, realm, password)
}

func doASExchange(cfg *config.Config, realm string, cname types.PrincipalName, password string, pk *pkinitBundle) (messages.ASRep, error) {
	asReq, err := messages.NewASReqForTGT(realm, cfg, cname)
	if err != nil {
		return messages.ASRep{}, err
	}
	rb, err := sendASReq(cfg, realm, mustMarshal(asReq))
	if err != nil {
		if ke, ok := err.(messages.KRBError); ok && ke.ErrorCode == errorcode.KDC_ERR_PREAUTH_REQUIRED {
			if pk != nil {
				core, err := asReq.Marshal()
				if err != nil {
					return messages.ASRep{}, err
				}
				paVal, err := pkinit.BuildRequest(pk.certDER, core, pk.signer)
				if err != nil {
					return messages.ASRep{}, err
				}
				asReq.PAData = append(asReq.PAData, types.PAData{PADataType: patype.PA_PK_AS_REQ, PADataValue: paVal})
			} else {
				if err := addEncTimestamp(&asReq, password, cname, realm, ke); err != nil {
					return messages.ASRep{}, err
				}
			}
			rb, err = sendASReq(cfg, realm, mustMarshal(asReq))
		}
		if err != nil {
			return messages.ASRep{}, err
		}
	}
	var asRep messages.ASRep
	if err := asRep.Unmarshal(rb); err != nil {
		return messages.ASRep{}, err
	}
	etype := asRep.EncPart.EType
	key, _, err := krbcrypto.GetKeyFromPassword(password, cname, realm, etype, types.PADataSequence{})
	if err != nil {
		return messages.ASRep{}, err
	}
	b, err := krbcrypto.DecryptEncPart(asRep.EncPart, key, keyusage.AS_REP_ENCPART)
	if err != nil {
		return messages.ASRep{}, err
	}
	if err := asRep.DecryptedEncPart.Unmarshal(b); err != nil {
		return messages.ASRep{}, err
	}
	return asRep, nil
}

type pkinitBundle struct {
	certDER []byte
	signer  crypto.Signer
}

func addEncTimestamp(asReq *messages.ASReq, password string, cname types.PrincipalName, realm string, ke messages.KRBError) error {
	etypeID := int32(18)
	var pas types.PADataSequence
	if len(ke.EData) > 0 {
		_ = pas.Unmarshal(ke.EData)
		for _, pa := range pas {
			if pa.PADataType == patype.PA_ETYPE_INFO2 {
				info, e := pa.GetETypeInfo2()
				if e == nil && len(info) > 0 {
					etypeID = info[0].EType
				}
			}
		}
	}
	key, _, err := krbcrypto.GetKeyFromPassword(password, cname, realm, etypeID, types.PADataSequence{})
	if err != nil {
		return err
	}
	paTSb, err := types.GetPAEncTSEncAsnMarshalled()
	if err != nil {
		return err
	}
	paEncTS, err := krbcrypto.GetEncryptedData(paTSb, key, keyusage.AS_REQ_PA_ENC_TIMESTAMP, 0)
	if err != nil {
		return err
	}
	pb, err := paEncTS.Marshal()
	if err != nil {
		return err
	}
	asReq.PAData = append(asReq.PAData, types.PAData{PADataType: patype.PA_ENC_TIMESTAMP, PADataValue: pb})
	return nil
}

func sendASReq(cfg *config.Config, realm string, req []byte) ([]byte, error) {
	_, kdcs, err := cfg.GetKDCs(realm, true)
	if err != nil {
		return nil, err
	}
	var last error
	for i := 1; i <= len(kdcs); i++ {
		rb, err := sendTCP(kdcs[i], req)
		if err != nil {
			last = err
			continue
		}
		return rb, nil
	}
	return nil, last
}

func mustMarshal(asReq messages.ASReq) []byte {
	b, _ := asReq.Marshal()
	return b
}

func loadCertDER(certFile string) ([]byte, error) {
	der, _, err := pkinit.LoadCertPEM(certFile)
	return der, err
}

func loadSigner(certFile, keyFile string) (crypto.Signer, error) {
	if keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		if s, ok := cert.PrivateKey.(crypto.Signer); ok {
			return s, nil
		}
		return nil, fmt.Errorf("private key is not crypto.Signer")
	}
	// key in same file as cert
	cert, err := tls.LoadX509KeyPair(certFile, certFile)
	if err != nil {
		return nil, err
	}
	if s, ok := cert.PrivateKey.(crypto.Signer); ok {
		return s, nil
	}
	return nil, fmt.Errorf("private key is not crypto.Signer")
}

func putKCM(store *ccache.Store, principal, realm, password string) error {
	name, err := CacheName()
	if err != nil {
		return err
	}
	rec, err := kcm.MarshalRecord(kcm.Record{
		Principal: principal,
		Realm:     realm,
		Password:  password,
		CCache:    store.Bytes(),
	})
	if err != nil {
		return err
	}
	return KCMClient().Put(name, rec)
}

func LoadKCMRecord() (kcm.Record, error) {
	name, err := CacheName()
	if err != nil {
		return kcm.Record{}, err
	}
	raw, err := KCMClient().Get(name)
	if err != nil {
		return kcm.Record{}, err
	}
	return kcm.UnmarshalRecord(raw)
}

func LoadCCache() (*credentials.CCache, error) {
	rec, err := LoadKCMRecord()
	if err != nil {
		return nil, err
	}
	cc := &credentials.CCache{}
	if err := cc.Unmarshal(rec.CCache); err != nil {
		return nil, err
	}
	return cc, nil
}

func LoadCCacheBytes() ([]byte, error) {
	rec, err := LoadKCMRecord()
	if err != nil {
		return nil, err
	}
	return rec.CCache, nil
}

func DestroyCCache() error {
	name, err := CacheName()
	if err != nil {
		return err
	}
	return KCMClient().Destroy(name)
}

