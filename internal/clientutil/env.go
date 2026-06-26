package clientutil

import (
	"os"
	"strconv"

	"github.com/jcmturner/gokrb5/v8/config"
	"github.com/princemathew/kerberos-experiments/internal/kcm"
	"github.com/princemathew/kerberos-experiments/internal/paths"
)

func LoadKrb5Config() (*config.Config, error) {
	p := paths.Krb5Conf()
	if _, err := os.Stat(p); err != nil {
		return config.NewFromString(defaultKrb5Conf())
	}
	return config.Load(p)
}

func KCMClient() *kcm.Client {
	return kcm.NewClient(paths.KCMSocket())
}

func CacheName() (string, error) {
	if v := os.Getenv("KRB5CCNAME"); v != "" {
		return kcm.ParseKCMName(v)
	}
	return fmtUIDCache(os.Getuid(), "primary")
}

func fmtUIDCache(uid int, name string) (string, error) {
	return strconv.Itoa(uid) + ":" + name, nil
}

func defaultKrb5Conf() string {
	return `[libdefaults]
 default_realm = TOY.LAB
 dns_lookup_kdc = false
 dns_lookup_realm = false
 forwardable = true
 renewable = true
 ticket_lifetime = 8h
 renew_lifetime = 7d
 udp_preference_limit = 1
 default_ccache_name = KCM:toy:%{uid}:primary
 preferred_preauth_types = 18
 default_tkt_enctypes = 18
 default_tgs_enctypes = 18

[realms]
 TOY.LAB = {
  kdc = 127.0.0.1:8888
 }

[domain_realm]
 .toy.lab = TOY.LAB
 toy.lab = TOY.LAB
`
}
