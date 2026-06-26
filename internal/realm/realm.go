package realm

import (
	"fmt"
	"time"

	"github.com/jcmturner/gokrb5/v8/keytab"
)

// Store holds KDC configuration loaded at startup.
type Store struct {
	Policies   Policies
	Principals PrincipalDB
	Keytab     *keytab.Keytab
}

func Open(policiesPath, principalsPath, keytabPath string) (*Store, error) {
	pol, err := LoadPolicies(policiesPath)
	if err != nil {
		return nil, fmt.Errorf("policies: %w", err)
	}
	if keytabPath != "" {
		pol.KeytabPath = keytabPath
	}
	if principalsPath != "" {
		pol.PrincipalsPath = principalsPath
	}
	princ, err := LoadPrincipals(pol.PrincipalsPath)
	if err != nil {
		return nil, fmt.Errorf("principals: %w", err)
	}
	kt, err := keytab.Load(pol.KeytabPath)
	if err != nil {
		return nil, fmt.Errorf("keytab: %w", err)
	}
	return &Store{Policies: pol, Principals: princ, Keytab: kt}, nil
}

func (s *Store) Now() time.Time { return time.Now().UTC() }
