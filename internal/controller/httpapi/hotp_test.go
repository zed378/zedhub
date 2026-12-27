package httpapi_test

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- RFC 6238 uses HMAC-SHA-1.
	"encoding/binary"
	"fmt"
)

// hotp is written again here, so the tests do not check the code against itself.
func hotp(secret []byte, counter uint64) string {
	mac := hmac.New(sha1.New, secret)
	_ = binary.Write(mac, binary.BigEndian, counter)
	sum := mac.Sum(nil)
	at := sum[len(sum)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at:at+4])&0x7fffffff)%1_000_000)
}
