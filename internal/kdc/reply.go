package kdc

import (
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/princemathew/kerberos-experiments/internal/realm"
)

func ticketFlags(p realm.Policies, renewal bool) asn1.BitString {
	f := types.NewKrbFlags()
	types.SetFlag(&f, flags.Initial)
	types.SetFlag(&f, flags.PreAuthent)
	if p.Forwardable {
		types.SetFlag(&f, flags.Forwardable)
	}
	if p.Proxiable {
		types.SetFlag(&f, flags.Proxiable)
	}
	if p.Renewable {
		types.SetFlag(&f, flags.Renewable)
	}
	if renewal {
		types.SetFlag(&f, flags.Renew)
	}
	return f
}

func issueTicket(
	store *realm.Store,
	cname types.PrincipalName,
	crealm string,
	sname types.PrincipalName,
	srealm string,
	etype int32,
	renewal bool,
	authTime time.Time,
) (messages.Ticket, types.EncryptionKey, error) {
	till := authTime.Add(store.Policies.TicketLifetime)
	start := authTime
	renew := time.Time{}
	if store.Policies.Renewable {
		renew = authTime.Add(store.Policies.RenewLifetime)
	}
	return messages.NewTicket(
		cname, crealm, sname, srealm,
		ticketFlags(store.Policies, renewal),
		store.Keytab, etype, 1,
		authTime, start, till, renew,
	)
}

func buildEncKDCRepPart(
	store *realm.Store,
	nonce int,
	cname types.PrincipalName,
	crealm string,
	sname types.PrincipalName,
	srealm string,
	sessionKey types.EncryptionKey,
	authTime time.Time,
	renewal bool,
) messages.EncKDCRepPart {
	till := authTime.Add(store.Policies.TicketLifetime)
	start := authTime
	renew := time.Time{}
	if store.Policies.Renewable {
		renew = authTime.Add(store.Policies.RenewLifetime)
	}
	return messages.EncKDCRepPart{
		Key:       sessionKey,
		LastReqs:  []messages.LastReq{{LRType: 0, LRValue: authTime}},
		Nonce:     nonce,
		Flags:     ticketFlags(store.Policies, renewal),
		AuthTime:  authTime,
		StartTime: start,
		EndTime:   till,
		RenewTill: renew,
		SRealm:    srealm,
		SName:     sname,
	}
}

func encryptASRepPart(
	enc messages.EncKDCRepPart,
	password string,
	cname types.PrincipalName,
	crealm string,
	etype int32,
) (types.EncryptedData, error) {
	b, err := enc.Marshal()
	if err != nil {
		return types.EncryptedData{}, err
	}
	key, _, err := crypto.GetKeyFromPassword(password, cname, crealm, etype, types.PADataSequence{})
	if err != nil {
		return types.EncryptedData{}, err
	}
	return crypto.GetEncryptedData(b, key, keyusage.AS_REP_ENCPART, 0)
}

func encryptTGSRepPart(enc messages.EncKDCRepPart, sessionKey types.EncryptionKey) (types.EncryptedData, error) {
	b, err := enc.Marshal()
	if err != nil {
		return types.EncryptedData{}, err
	}
	return crypto.GetEncryptedData(b, sessionKey, keyusage.TGS_REP_ENCPART_SESSION_KEY, 0)
}

func newASRep(
	store *realm.Store,
	cname types.PrincipalName,
	crealm string,
	sname types.PrincipalName,
	password string,
	nonce int,
	etype int32,
	authTime time.Time,
) (messages.ASRep, error) {
	srealm := crealm
	if sname.NameType == nametype.KRB_NT_SRV_INST && len(sname.NameString) > 1 {
		srealm = sname.NameString[len(sname.NameString)-1]
	}
	tkt, sessionKey, err := issueTicket(store, cname, crealm, sname, srealm, etype, false, authTime)
	if err != nil {
		return messages.ASRep{}, err
	}
	encPart := buildEncKDCRepPart(store, nonce, cname, crealm, sname, srealm, sessionKey, authTime, false)
	ed, err := encryptASRepPart(encPart, password, cname, crealm, etype)
	if err != nil {
		return messages.ASRep{}, err
	}
	return messages.ASRep{
		KDCRepFields: messages.KDCRepFields{
			PVNO:    iana.PVNO,
			MsgType: msgtype.KRB_AS_REP,
			CRealm:  crealm,
			CName:   cname,
			Ticket:  tkt,
			EncPart: ed,
		},
	}, nil
}

func newTGSRep(
	store *realm.Store,
	cname types.PrincipalName,
	crealm string,
	sname types.PrincipalName,
	srealm string,
	tgtSession types.EncryptionKey,
	nonce int,
	etype int32,
	authTime time.Time,
	renewal bool,
) (messages.TGSRep, error) {
	tkt, sessionKey, err := issueTicket(store, cname, crealm, sname, srealm, etype, renewal, authTime)
	if err != nil {
		return messages.TGSRep{}, err
	}
	encPart := buildEncKDCRepPart(store, nonce, cname, crealm, sname, srealm, sessionKey, authTime, renewal)
	ed, err := encryptTGSRepPart(encPart, tgtSession)
	if err != nil {
		return messages.TGSRep{}, err
	}
	return messages.TGSRep{
		KDCRepFields: messages.KDCRepFields{
			PVNO:    iana.PVNO,
			MsgType: msgtype.KRB_TGS_REP,
			CRealm:  crealm,
			CName:   cname,
			Ticket:  tkt,
			EncPart: ed,
		},
	}, nil
}

func krbtgtName(realm string) types.PrincipalName {
	return types.PrincipalName{
		NameType:   nametype.KRB_NT_SRV_INST,
		NameString: []string{"krbtgt", realm},
	}
}

func serviceRealm(sname types.PrincipalName, defaultRealm string) string {
	if sname.NameType == nametype.KRB_NT_SRV_INST && len(sname.NameString) > 1 {
		return sname.NameString[len(sname.NameString)-1]
	}
	return defaultRealm
}

// Ensure keytab has krbtgt and service keys (used during setup, referenced here for docs).
var _ = keytab.New
