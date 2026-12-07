package config

import (
	"fmt"
	"testing"
)

// AB-04/AB-21: malformed escapes must not silently change configuration bytes.
func TestAB04_ConfigRejectsSurrogateReplacement(t *testing.T) {
	for _, field := range []string{"controllerURL", "controllerID", "caFile", "proxyFile", "stateDir", "operatorGroup"} {
		for _, encoded := range []string{`\ud800`, `\udfff`, `\ufffd`, "\uFFFD"} {
			t.Run(field+"/"+encoded, func(t *testing.T) {
				fields := map[string]string{
					"controllerURL": `"https://controller.example"`,
					"controllerID":  `"controller.example"`,
					"caFile":        `"/ca.pem"`,
					"proxyFile":     `"/proxy.json"`,
					"stateDir":      `"/state"`,
					"operatorGroup": `"zedhub"`,
				}
				value := `"/` + encoded + `"`
				switch field {
				case "controllerURL":
					value = `"https://` + encoded + `.example"`
				case "controllerID", "operatorGroup":
					value = `"` + encoded + `"`
				}
				fields[field] = value
				data := fmt.Sprintf(`{"controllerURL":%s,"controllerID":%s,"caFile":%s,"proxyFile":%s,"stateDir":%s,"operatorGroup":%s}`,
					fields["controllerURL"], fields["controllerID"], fields["caFile"], fields["proxyFile"], fields["stateDir"], fields["operatorGroup"])
				cfg, err := Parse([]byte(data))
				if cfg != nil || err != ErrInvalidConfig {
					t.Fatalf("replacement string accepted: config present=%v, error=%v", cfg != nil, err)
				}
			})
		}
	}
}

func TestAB04_ConfigPreservesValidSurrogatePair(t *testing.T) {
	cfg, err := Parse([]byte(`{"controllerID":"controller.example","caFile":"/ca-\ud83d\ude00.pem"}`))
	if err != nil || cfg == nil || cfg.CAFile != "/ca-\U0001F600.pem" {
		t.Fatalf("valid Unicode path was not preserved: %v", err)
	}
}
