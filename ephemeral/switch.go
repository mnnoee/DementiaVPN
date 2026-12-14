package ephemeral

import (
	"bufio"
	"fmt"
	"net"
	"strings"
)

// readPrivateKey asks the UAPI socket for the device private key.
func readPrivateKey(uapiPath string) (string, error) {
	c, err := net.Dial("unix", uapiPath)
	if err != nil {
		return "", fmt.Errorf("ephemeral: dial uapi: %w", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("get=1\n\n")); err != nil {
		return "", err
	}
	scanner := bufio.NewScanner(c)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "private_key=") {
			return strings.TrimPrefix(line, "private_key="), nil
		}
		if line == "errno=0" {
			break
		}
	}
	return "", fmt.Errorf("ephemeral: private key not found in uapi response")
}

// SwitchPrivateKey replaces the device private key and returns a function
// that restores the previous one. The caller is responsible for assigning the
// granted address to the interface.
func SwitchPrivateKey(uapiPath, newPrivateKeyHex string) (restore func() error, err error) {
	old, err := readPrivateKey(uapiPath)
	if err != nil {
		return nil, err
	}
	if err := uapiRequest(uapiPath, []string{"private_key=" + newPrivateKeyHex}); err != nil {
		return nil, err
	}
	return func() error {
		return uapiRequest(uapiPath, []string{"private_key=" + old})
	}, nil
}
