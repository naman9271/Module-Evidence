package config_test

import (
	"fmt"
	"log"

	"github.com/naman9271/Module-Evidence/config"
)

func ExampleParse() {
	cfg, err := config.Parse([]byte("version: 1\nname: team\nnetwork:\n  private_patterns: [git.example.org]\nlicense:\n  unknown: fail\n"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(cfg.Name, cfg.Network.PrivatePatterns, cfg.License.Unknown, cfg.Network.Workers)
	// Output: team [git.example.org] fail 4
}
