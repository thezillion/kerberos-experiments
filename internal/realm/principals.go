package realm

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

type Principal struct {
	Name     string `yaml:"name"`
	Password string `yaml:"password,omitempty"`
	PKINIT   *PKINITMapping `yaml:"pkinit,omitempty"`
	Disabled bool   `yaml:"disabled"`
}

type PKINITMapping struct {
	CertSubject string `yaml:"cert_subject"` // e.g. CN=pkuser@TOY.LAB
}

type PrincipalDB struct {
	Principals []Principal `yaml:"principals"`
}

func LoadPrincipals(path string) (PrincipalDB, error) {
	var db PrincipalDB
	b, err := os.ReadFile(path)
	if err != nil {
		return db, err
	}
	if err := yaml.Unmarshal(b, &db); err != nil {
		return db, err
	}
	return db, nil
}

func (db PrincipalDB) Lookup(name, realm string) (*Principal, error) {
	want := strings.ToUpper(realm)
	reqUser := name
	if i := strings.Index(name, "@"); i >= 0 {
		reqUser = name[:i]
	}
	for i := range db.Principals {
		p := &db.Principals[i]
		if p.Disabled {
			continue
		}
		dbUser := p.Name
		if j := strings.Index(dbUser, "@"); j >= 0 {
			dbUser = dbUser[:j]
		}
		if strings.EqualFold(dbUser, reqUser) {
			return p, nil
		}
		full := p.Name
		if !strings.Contains(full, "@") {
			full = strings.ToUpper(dbUser) + "@" + want
		}
		if strings.EqualFold(full, strings.ToUpper(reqUser)+"@"+want) {
			return p, nil
		}
	}
	return nil, fmt.Errorf("principal %s@%s not found", name, realm)
}

func (db PrincipalDB) LookupByCertSubject(subject string) (*Principal, error) {
	subject = strings.TrimSpace(subject)
	for i := range db.Principals {
		p := &db.Principals[i]
		if p.Disabled || p.PKINIT == nil {
			continue
		}
		if strings.EqualFold(p.PKINIT.CertSubject, subject) {
			return p, nil
		}
	}
	return nil, fmt.Errorf("no principal for cert subject %q", subject)
}
