package ccache

import (
	"encoding/binary"
	"os"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
)

// Store holds raw MIT credential cache v4 bytes.
type Store struct {
	raw []byte
}

func NewFromASRep(cname types.PrincipalName, crealm string, asRep messages.ASRep) (*Store, error) {
	tkt, err := asRep.Ticket.Marshal()
	if err != nil {
		return nil, err
	}
	raw, err := buildFile(cname, crealm, asRep.DecryptedEncPart.SName, asRep.DecryptedEncPart.SRealm,
		asRep.DecryptedEncPart.Key, asRep.DecryptedEncPart.Flags, asRep.DecryptedEncPart.AuthTime,
		asRep.DecryptedEncPart.StartTime, asRep.DecryptedEncPart.EndTime, asRep.DecryptedEncPart.RenewTill, tkt)
	if err != nil {
		return nil, err
	}
	return &Store{raw: raw}, nil
}

func (s *Store) AddTGS(cname types.PrincipalName, crealm string, tgsRep messages.TGSRep) error {
	tkt, err := tgsRep.Ticket.Marshal()
	if err != nil {
		return err
	}
	extra, err := buildCredential(cname, crealm, tgsRep.Ticket.SName, tgsRep.Ticket.Realm,
		tgsRep.DecryptedEncPart.Key, tgsRep.DecryptedEncPart.Flags, tgsRep.DecryptedEncPart.AuthTime,
		tgsRep.DecryptedEncPart.StartTime, tgsRep.DecryptedEncPart.EndTime, tgsRep.DecryptedEncPart.RenewTill, tkt)
	if err != nil {
		return err
	}
	s.raw = append(s.raw, extra...)
	return nil
}

func (s *Store) Bytes() []byte { return append([]byte(nil), s.raw...) }

func (s *Store) Load() (*credentials.CCache, error) {
	cc := &credentials.CCache{}
	if err := cc.Unmarshal(s.raw); err != nil {
		return nil, err
	}
	return cc, nil
}

func (s *Store) WriteFile(path string) error {
	return os.WriteFile(path, s.raw, 0600)
}

func buildFile(cname types.PrincipalName, crealm string, sname types.PrincipalName, srealm string,
	key types.EncryptionKey, flags asn1.BitString, auth, start, end, renew time.Time, ticket []byte) ([]byte, error) {
	var b []byte
	b = append(b, 5, 4, 0, 0) // v4 + empty header
	b = append(b, writePrincipal(binary.BigEndian, cname, crealm)...)
	cred, err := buildCredential(cname, crealm, sname, srealm, key, flags, auth, start, end, renew, ticket)
	if err != nil {
		return nil, err
	}
	b = append(b, cred...)
	return b, nil
}

func buildCredential(cname types.PrincipalName, crealm string, sname types.PrincipalName, srealm string,
	key types.EncryptionKey, flags asn1.BitString, auth, start, end, renew time.Time, ticket []byte) ([]byte, error) {
	e := binary.BigEndian
	var body []byte
	body = append(body, writePrincipal(e, cname, crealm)...)
	body = append(body, writePrincipal(e, sname, srealm)...)
	body = append(body, writeInt16(e, int16(key.KeyType))...)
	body = append(body, writeData(e, key.KeyValue)...)
	body = append(body, writeTime(e, auth)...)
	body = append(body, writeTime(e, start)...)
	body = append(body, writeTime(e, end)...)
	body = append(body, writeTime(e, renew)...)
	body = append(body, byte(0)) // is_skey
	tf := make([]byte, 4)
	if len(flags.Bytes) >= 4 {
		copy(tf, flags.Bytes[:4])
	} else {
		copy(tf[4-len(flags.Bytes):], flags.Bytes)
	}
	body = append(body, tf...)
	body = append(body, writeInt32(e, 0)...)
	body = append(body, writeInt32(e, 0)...)
	body = append(body, writeData(e, ticket)...)
	body = append(body, writeData(e, nil)...)
	body = append(body, writeInt32(e, 1)...)
	return body, nil
}

func writePrincipal(e binary.ByteOrder, pn types.PrincipalName, realm string) []byte {
	var b []byte
	b = append(b, writeInt32(e, int32(pn.NameType))...)
	b = append(b, writeInt32(e, int32(len(pn.NameString)))...)
	b = append(b, writeInt32(e, int32(len(realm)))...)
	b = append(b, []byte(realm)...)
	for _, comp := range pn.NameString {
		b = append(b, writeInt32(e, int32(len(comp)))...)
		b = append(b, []byte(comp)...)
	}
	return b
}

func writeInt16(e binary.ByteOrder, v int16) []byte {
	b := make([]byte, 2)
	e.PutUint16(b, uint16(v))
	return b
}

func writeInt32(e binary.ByteOrder, v int32) []byte {
	b := make([]byte, 4)
	e.PutUint32(b, uint32(v))
	return b
}

func writeData(e binary.ByteOrder, d []byte) []byte {
	return append(writeInt32(e, int32(len(d))), d...)
}

func writeTime(e binary.ByteOrder, t time.Time) []byte {
	return writeInt32(e, int32(t.Unix()))
}
