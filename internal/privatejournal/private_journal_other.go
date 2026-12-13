//go:build !linux

package privatejournal

import (
	"errors"
	"os"
)

// The private journal uses Linux openat(O_NOFOLLOW) and directory fsync.
// Refuse weaker implicit portability rather than silently dropping controls.
var errPrivateJournalPlatform = errors.New("private journals require Linux secure directory operations")

func OpenDirectory(string) (*os.File, error) {
	return nil, errPrivateJournalPlatform
}
func VerifyDirectory(*os.File, string) error {
	return errPrivateJournalPlatform
}
func CreateRecord(*os.File, string, string, []byte) error {
	return errPrivateJournalPlatform
}
func ReadRecord(*os.File, string, string, int64) ([]byte, error) {
	return nil, errPrivateJournalPlatform
}
