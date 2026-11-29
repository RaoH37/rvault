package client_test

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/RaoH37/rvault/client"
)

// Read a secret with the configuration of the rvault command: RVAULT_URL,
// RVAULT_KEY, RVAULT_CA and ~/.config/rvault/client.toml.
func ExampleNewFromConfig() {
	cfg, err := client.LoadConfig(client.DefaultConfigPath(), false)
	if err != nil {
		log.Fatal(err)
	}
	c, err := client.NewFromConfig(cfg, client.Options{})
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()

	secret, err := c.Raw(context.Background(), "MyWebService")
	switch {
	case errors.Is(err, client.ErrNotFound):
		log.Fatal("no such credential")
	case err != nil:
		log.Fatal(err)
	}
	fmt.Printf("%d bytes\n", len(secret))
}
