package kdc

import (
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/patype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

func (s *Server) handleTGSReq(req messages.TGSReq) ([]byte, error) {
	store := s.Store
	realmName := store.Policies.Realm

	pa, ok := paGet(req.PAData, patype.PA_TGS_REQ)
	if !ok {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_TGT_REVOKED, "missing PA-TGS-REQ")
	}
	var apReq messages.APReq
	if err := apReq.Unmarshal(pa.PADataValue); err != nil {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_BAD_PVNO, err.Error())
	}
	if err := apReq.Ticket.DecryptEncPart(s.Store.Keytab, nil); err != nil {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_TGT_REVOKED, err.Error())
	}
	tgt := apReq.Ticket
	sessionKey := tgt.DecryptedEncPart.Key

	if err := apReq.DecryptAuthenticator(sessionKey); err != nil {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_TGT_REVOKED, "authenticator decrypt failed")
	}

	bodyBytes, err := req.ReqBody.Marshal()
	if err != nil {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_BAD_PVNO, err.Error())
	}
	et, err := crypto.GetEtype(sessionKey.KeyType)
	if err != nil {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_ETYPE_NOSUPP, err.Error())
	}
	if !et.VerifyChecksum(sessionKey.KeyValue, bodyBytes, apReq.Authenticator.Cksum.Checksum, keyusage.TGS_REQ_PA_TGS_REQ_AP_REQ_AUTHENTICATOR_CHKSUM) {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_TGT_REVOKED, "checksum mismatch")
	}

	if !tgt.DecryptedEncPart.CName.Equal(req.ReqBody.CName) {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_TGT_REVOKED, "client name mismatch")
	}

	etypeID := store.Policies.PickEtype(req.ReqBody.EType)
	srealm := serviceRealm(req.ReqBody.SName, realmName)
	renewal := types.IsFlagSet(&req.ReqBody.KDCOptions, flags.Renew)

	authTime := store.Now()
	if !tgt.DecryptedEncPart.AuthTime.IsZero() {
		authTime = tgt.DecryptedEncPart.AuthTime
	}

	tgsRep, err := newTGSRep(
		store,
		req.ReqBody.CName,
		tgt.DecryptedEncPart.CRealm,
		req.ReqBody.SName,
		srealm,
		sessionKey,
		req.ReqBody.Nonce,
		etypeID,
		authTime,
		renewal,
	)
	if err != nil {
		return s.krbError(req.ReqBody.SName, realmName, errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN, err.Error())
	}
	return tgsRep.Marshal()
}
