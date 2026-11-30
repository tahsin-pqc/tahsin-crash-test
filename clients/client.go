package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
)

func main() {
	// args: host port cafile groups(comma, "" = default)
	host, port, ca, groups := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	pem, _ := os.ReadFile(ca)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	cfg := &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13}
	m := map[string]tls.CurveID{"X25519": tls.X25519, "X25519MLKEM768": tls.X25519MLKEM768, "secp256r1": tls.CurveP256, "SecP256r1MLKEM768": tls.SecP256r1MLKEM768, "MLKEM768": 0}
	if groups != "" {
		for _, g := range strings.Split(groups, ",") {
			id, ok := m[g]
			if !ok || id == 0 {
				out, _ := json.Marshal(map[string]any{"ok": false, "runtime": runtime.Version(), "error": "group not supported by this client: " + g})
				fmt.Println(string(out))
				return
			}
			cfg.CurvePreferences = append(cfg.CurvePreferences, id)
		}
	}
	c, err := tls.Dial("tcp", host+":"+port, cfg)
	res := map[string]any{"runtime": runtime.Version()}
	if err != nil {
		res["ok"] = false
		res["error"] = err.Error()
	} else {
		st := c.ConnectionState()
		res["ok"] = true
		res["version"] = tls.VersionName(st.Version)
		res["cipher"] = tls.CipherSuiteName(st.CipherSuite)
		res["group"] = st.CurveID.String()
		c.Close()
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}
