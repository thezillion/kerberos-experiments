package ccache

import (
	"encoding/binary"
	"fmt"
	"time"
)

// Entry is a human-readable credential cache row for klist.
type Entry struct {
	Client string
	Server string
	Auth   time.Time
	Start  time.Time
	End    time.Time
	Renew  time.Time
	Flags  []byte
}

// List parses MIT ccache v4 bytes produced by this project.
func List(raw []byte) (defaultPrincipal string, entries []Entry, err error) {
	if len(raw) < 6 || raw[0] != 5 {
		return "", nil, fmt.Errorf("not a credential cache file")
	}
	p := 2
	if raw[1] == 4 {
		hlen := int(binary.BigEndian.Uint16(raw[p : p+2]))
		p += 2
		for p <= hlen && p+4 <= len(raw) {
			t := binary.BigEndian.Uint16(raw[p : p+2])
			l := int(binary.BigEndian.Uint16(raw[p+2 : p+4]))
			p += 4 + l
			_ = t
		}
	}
	nt, comps, realm, np, err := readPrincipal(raw, p)
	if err != nil {
		return "", nil, err
	}
	p = np
	defaultPrincipal = fmt.Sprintf("%s@%s", joinComps(comps), realm)
	_ = nt
	for p < len(raw) {
		client, server, en, np, err := readCred(raw, p)
		if err != nil {
			break
		}
		p = np
		entries = append(entries, Entry{
			Client: client,
			Server: server,
			Auth:   en.Auth,
			Start:  en.Start,
			End:    en.End,
			Renew:  en.Renew,
			Flags:  en.Flags,
		})
	}
	return defaultPrincipal, entries, nil
}

func joinComps(c []string) string {
	if len(c) == 0 {
		return ""
	}
	s := c[0]
	for i := 1; i < len(c); i++ {
		s += "/" + c[i]
	}
	return s
}

func readPrincipal(b []byte, p int) (nameType int32, comps []string, realm string, np int, err error) {
	if p+8 > len(b) {
		return 0, nil, "", p, fmt.Errorf("truncated principal")
	}
	nameType = int32(binary.BigEndian.Uint32(b[p : p+4]))
	p += 4
	nc := int(binary.BigEndian.Uint32(b[p : p+4]))
	p += 4
	rlen := int(binary.BigEndian.Uint32(b[p : p+4]))
	p += 4
	if p+rlen > len(b) {
		return 0, nil, "", p, fmt.Errorf("truncated realm")
	}
	realm = string(b[p : p+rlen])
	p += rlen
	for i := 0; i < nc; i++ {
		if p+4 > len(b) {
			return 0, nil, "", p, fmt.Errorf("truncated component len")
		}
		cl := int(binary.BigEndian.Uint32(b[p : p+4]))
		p += 4
		if p+cl > len(b) {
			return 0, nil, "", p, fmt.Errorf("truncated component")
		}
		comps = append(comps, string(b[p:p+cl]))
		p += cl
	}
	return nameType, comps, realm, p, nil
}

func readCred(b []byte, p int) (client, server string, e Entry, np int, err error) {
	_, ccomps, cre, p, err := readPrincipal(b, p)
	if err != nil {
		return "", "", e, p, err
	}
	_, scomps, sre, p, err := readPrincipal(b, p)
	if err != nil {
		return "", "", e, p, err
	}
	if p+2 > len(b) {
		return "", "", e, p, fmt.Errorf("truncated key")
	}
	p += 2 // key type
	if p+4 > len(b) {
		return "", "", e, p, fmt.Errorf("truncated key len")
	}
	kl := int(binary.BigEndian.Uint32(b[p : p+4]))
	p += 4
	p += kl
	for i := 0; i < 4; i++ {
		if p+4 > len(b) {
			return "", "", e, p, fmt.Errorf("truncated timestamp")
		}
		ts := time.Unix(int64(binary.BigEndian.Uint32(b[p:p+4])), 0)
		p += 4
		switch i {
		case 0:
			e.Auth = ts
		case 1:
			e.Start = ts
		case 2:
			e.End = ts
		case 3:
			e.Renew = ts
		}
	}
	if p >= len(b) {
		return "", "", e, p, fmt.Errorf("truncated post-times")
	}
	p++ // is_skey
	if p+4 > len(b) {
		return "", "", e, p, fmt.Errorf("truncated flags")
	}
	e.Flags = append([]byte(nil), b[p:p+4]...)
	p += 4
	if p+4 > len(b) {
		return "", "", e, p, fmt.Errorf("truncated addrs")
	}
	naddr := int(binary.BigEndian.Uint32(b[p : p+4]))
	p += 4
	for i := 0; i < naddr; i++ {
		if p+4 > len(b) {
			return "", "", e, p, fmt.Errorf("truncated addr")
		}
		al := int(binary.BigEndian.Uint32(b[p : p+4]))
		p += 4
		p += 2 + al // type + data with len prefix simplified - skip using readData pattern
	}
	if p+4 > len(b) {
		return "", "", e, p, fmt.Errorf("truncated authdata count")
	}
	nauth := int(binary.BigEndian.Uint32(b[p : p+4]))
	p += 4
	for i := 0; i < nauth; i++ {
		p += 2
		if p+4 > len(b) {
			return "", "", e, p, fmt.Errorf("truncated authdata")
		}
		al := int(binary.BigEndian.Uint32(b[p : p+4]))
		p += 4 + al
	}
	if p+4 > len(b) {
		return "", "", e, p, fmt.Errorf("truncated ticket len")
	}
	tl := int(binary.BigEndian.Uint32(b[p : p+4]))
	p += 4 + tl
	if p+4 > len(b) {
		return client, server, e, p, nil
	}
	sl := int(binary.BigEndian.Uint32(b[p : p+4]))
	p += 4 + sl
	if p+4 <= len(b) {
		p += 4 // kvno
	}
	client = fmt.Sprintf("%s@%s", joinComps(ccomps), cre)
	server = fmt.Sprintf("%s@%s", joinComps(scomps), sre)
	return client, server, e, p, nil
}
