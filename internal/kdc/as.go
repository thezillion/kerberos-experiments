package kdc

import (
	"fmt"
	"strings"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/princemathew/kerberos-experiments/internal/pkinit"
	"github.com/princemathew/kerberos-experiments/internal/realm"
)

func (s *Server) handleASReq(req messages.ASReq) ([]byte, error) {
	store := s.Store
	realmName := store.Policies.Realm
	if req.ReqBody.Realm != "" && req.ReqBody.Realm != realmName {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_WRONG_REALM, "wrong realm")
	}
	cname := req.ReqBody.CName
	princ, err := store.Principals.Lookup(cname.PrincipalNameString(), realmName)
	if err != nil {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN, err.Error())
	}
	etypeID := store.Policies.PickEtype(req.ReqBody.EType)

	if store.Policies.RequirePreauth && !hasPreauth(req.PAData) {
		return s.preauthRequired(req, realmName, etypeID)
	}

	authTime := store.Now()
	if pa, ok := paGet(req.PAData, patype.PA_ENC_TIMESTAMP); ok {
		if err := verifyEncTimestamp(store, princ.Password, cname, realmName, etypeID, pa); err != nil {
			return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_PREAUTH_FAILED, err.Error())
		}
	} else if pa, ok := paGet(req.PAData, patype.PA_PK_AS_REQ); ok {
		if !store.Policies.AllowPKINIT {
			return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_PREAUTH_FAILED, "PKINIT disabled by policy")
		}
		if err := pkinit.VerifyRequest(store.Policies.PKINITCACert, pa.PADataValue, req); err != nil {
			return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_PREAUTH_FAILED, err.Error())
		}
		subject, err := pkinit.CertSubjectFromPA(pa.PADataValue)
		if err != nil {
			return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_PREAUTH_FAILED, err.Error())
		}
		mapped, err := store.Principals.LookupByCertSubject(subject)
		if err != nil {
			return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN, err.Error())
		}
		if mapped.Name != princ.Name && !namesMatch(mapped.Name, cname.PrincipalNameString(), realmName) {
			return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_PREAUTH_FAILED, "cert does not match requested principal")
		}
	} else if store.Policies.RequirePreauth {
		return s.preauthRequired(req, realmName, etypeID)
	}

	password := princ.Password
	if password == "" {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_PREAUTH_FAILED, "principal has no long-term key")
	}
	asRep, err := newASRep(store, cname, realmName, req.ReqBody.SName, password, req.ReqBody.Nonce, etypeID, authTime)
	if err != nil {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN, err.Error())
	}
	return asRep.Marshal()
}

func namesMatch(dbName, reqName, realm string) bool {
	full := dbName
	if !strings.Contains(full, "@") {
		full = dbName + "@" + realm
	}
	return strings.EqualFold(full, reqName+"@"+realm) || strings.EqualFold(dbName, reqName)
}

func hasPreauth(pas types.PADataSequence) bool {
	_, a := paGet(pas, patype.PA_ENC_TIMESTAMP)
	_, b := paGet(pas, patype.PA_PK_AS_REQ)
	return a || b
}

func verifyEncTimestamp(store *realm.Store, password string, cname types.PrincipalName, realm string, etypeID int32, pa types.PAData) error {
	key, _, err := crypto.GetKeyFromPassword(password, cname, realm, etypeID, types.PADataSequence{})
	if err != nil {
		return err
	}
	var ed types.EncryptedData
	if err := ed.Unmarshal(pa.PADataValue); err != nil {
		return err
	}
	plain, err := crypto.DecryptEncPart(ed, key, keyusage.AS_REQ_PA_ENC_TIMESTAMP)
	if err != nil {
		return err
	}
	ts, err := unmarshalPAEncTS(plain)
	if err != nil {
		return err
	}
	now := store.Now()
	if now.Sub(ts.PATimestamp) > store.Policies.ClockSkew || ts.PATimestamp.Sub(now) > store.Policies.ClockSkew {
		return fmt.Errorf("timestamp out of range")
	}
	return nil
}

func (s *Server) preauthRequired(req messages.ASReq, realmName string, etypeID int32) ([]byte, error) {
	eib, err := newETypeInfo2(etypeID)
	if err != nil {
		return nil, err
	}
	pas := types.PADataSequence{
		{PADataType: patype.PA_ETYPE_INFO2, PADataValue: eib},
	}
	if s.Store.Policies.AllowPKINIT {
		hint, _ := pkinit.PreauthHint()
		pas = append(pas, types.PAData{PADataType: patype.PA_PK_AS_REQ, PADataValue: hint})
	}
	errMsg := messages.NewKRBError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_PREAUTH_REQUIRED, "Pre-authentication required")
	errMsg.CName = req.ReqBody.CName
	errMsg.CRealm = realmName
	errMsg.EData, _ = asn1.Marshal(pas)
	return errMsg.Marshal()
}
