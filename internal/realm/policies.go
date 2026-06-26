package realm

import (
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Policies controls ticket lifetimes and authentication behavior for the toy KDC.
type Policies struct {
	Realm string `yaml:"realm"`

	TicketLifetime   time.Duration `yaml:"ticket_lifetime"`
	RenewLifetime    time.Duration `yaml:"renew_lifetime"`
	ClockSkew        time.Duration `yaml:"clock_skew"`
	RequirePreauth   bool          `yaml:"require_preauth"`
	AllowPKINIT      bool          `yaml:"allow_pkinit"`
	AllowedEnctypes  []int32       `yaml:"allowed_enctypes"`
	DefaultEtype     int32         `yaml:"default_etype"`
	Forwardable      bool          `yaml:"forwardable"`
	Proxiable        bool          `yaml:"proxiable"`
	Renewable        bool          `yaml:"renewable"`
	Listen           string        `yaml:"listen"`
	KeytabPath       string        `yaml:"keytab"`
	PrincipalsPath   string        `yaml:"principals"`
	PKINITCACert     string        `yaml:"pkinit_ca_cert"`
}

func DefaultPolicies() Policies {
	return Policies{
		Realm:           "TOY.LAB",
		TicketLifetime:  8 * time.Hour,
		RenewLifetime:   7 * 24 * time.Hour,
		ClockSkew:       5 * time.Minute,
		RequirePreauth:  true,
		AllowPKINIT:     true,
		AllowedEnctypes: []int32{18, 17},
		DefaultEtype:    18,
		Forwardable:     true,
		Proxiable:       false,
		Renewable:       true,
		Listen:          "127.0.0.1:8888",
	}
}

func LoadPolicies(path string) (Policies, error) {
	p := DefaultPolicies()
	b, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	if err := yaml.Unmarshal(b, &p); err != nil {
		return p, err
	}
	if p.TicketLifetime == 0 {
		p.TicketLifetime = 8 * time.Hour
	}
	if p.RenewLifetime == 0 {
		p.RenewLifetime = 7 * 24 * time.Hour
	}
	if p.ClockSkew == 0 {
		p.ClockSkew = 5 * time.Minute
	}
	if len(p.AllowedEnctypes) == 0 {
		p.AllowedEnctypes = []int32{18, 17}
	}
	if p.DefaultEtype == 0 {
		p.DefaultEtype = 18
	}
	return p, nil
}

func (p Policies) PickEtype(requested []int32) int32 {
	for _, r := range requested {
		for _, a := range p.AllowedEnctypes {
			if r == a {
				return r
			}
		}
	}
	return p.DefaultEtype
}
