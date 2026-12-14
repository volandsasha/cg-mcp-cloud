package main

import (
	"errors"
	"os"
)

// Linux is used only to exercise the protocol in tests. No persistent credential storage.
func loadCredentials() (credentials, error) { return credentials{}, os.ErrNotExist }
func saveCredentials(credentials) error {
	return errors.New("Windows build required for interactive client")
}
func credentialPathForJournal() (string, error) { return "", errors.New("Windows client only") }
func sealJournal(b []byte) ([]byte, error)      { return b, nil } // tests only
func unsealJournal(b []byte) ([]byte, error)    { return b, nil } // tests only

func lockClient() (func(), error) { return func() {}, nil }
