package paths

import (
	"os"
	"path/filepath"
)

// Root returns the toy Kerberos state directory (~/.toykerb or TOYKERB_HOME).
func Root() string {
	if h := os.Getenv("TOYKERB_HOME"); h != "" {
		return h
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".toykerb")
}

func ConfigDir() string  { return filepath.Join(Root(), "config") }
func DataDir() string    { return filepath.Join(Root(), "data") }
func KCMSocket() string  { return filepath.Join(Root(), "run", "kcm.sock") }
func Krb5Conf() string   { return filepath.Join(ConfigDir(), "krb5.conf") }
func KDCConfig() string  { return filepath.Join(ConfigDir(), "kdc.yaml") }
func Keytab() string     { return filepath.Join(DataDir(), "toy.lab.keytab") }
func CACert() string     { return filepath.Join(DataDir(), "ca.pem") }
