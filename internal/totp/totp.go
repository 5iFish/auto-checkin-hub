// Package totp 实现 RFC 6238 标准时间一次性验证码。
package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"hash"
	"strings"
	"time"
)

type Algorithm string

const (
	SHA1   Algorithm = "SHA1"
	SHA256 Algorithm = "SHA256"
)

// Options 的零值使用 SHA1、6 位及 30 秒步长。
type Options struct {
	Period    time.Duration
	Digits    int
	Algorithm Algorithm
}

type Generator struct {
	Options Options
	Now     func() time.Time
}

func New(options Options) *Generator {
	return &Generator{Options: normalize(options), Now: time.Now}
}

func (g *Generator) Generate(secret string) (string, error) {
	if g == nil {
		return "", errors.New("TOTP generator is nil")
	}
	now := g.Now
	if now == nil {
		now = time.Now
	}
	return GenerateAt(secret, now(), g.Options)
}

// GenerateAt 计算指定时间的验证码，Base32 忽略大小写、空白、短横线及填充符。
func GenerateAt(secret string, at time.Time, options Options) (string, error) {
	options = normalize(options)
	if options.Period < time.Second || options.Period%time.Second != 0 {
		return "", errors.New("TOTP period must be at least one second")
	}
	if options.Digits != 6 && options.Digits != 8 {
		return "", errors.New("TOTP digits must be 6 or 8")
	}
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	counter := at.Unix() / int64(options.Period/time.Second)
	if at.Unix() < 0 {
		return "", errors.New("TOTP time must not be before the Unix epoch")
	}
	var newHash func() hash.Hash
	switch options.Algorithm {
	case SHA1:
		newHash = sha1.New
	case SHA256:
		newHash = sha256.New
	default:
		return "", fmt.Errorf("unsupported TOTP algorithm %q", options.Algorithm)
	}
	mac := hmac.New(newHash, key)
	var msg [8]byte
	for i := range msg {
		msg[7-i] = byte(uint64(counter) >> (8 * i))
	}
	_, _ = mac.Write(msg[:])
	digest := mac.Sum(nil)
	offset := int(digest[len(digest)-1] & 0x0f)
	binaryCode := (uint32(digest[offset])&0x7f)<<24 |
		(uint32(digest[offset+1])&0xff)<<16 |
		(uint32(digest[offset+2])&0xff)<<8 |
		(uint32(digest[offset+3]) & 0xff)
	modulus := uint32(1)
	for i := 0; i < options.Digits; i++ {
		modulus *= 10
	}
	return fmt.Sprintf("%0*d", options.Digits, binaryCode%modulus), nil
}

func normalize(options Options) Options {
	if options.Period == 0 {
		options.Period = 30 * time.Second
	}
	if options.Digits == 0 {
		options.Digits = 6
	}
	if options.Algorithm == "" {
		options.Algorithm = SHA1
	}
	options.Algorithm = Algorithm(strings.ToUpper(string(options.Algorithm)))
	return options
}

func decodeSecret(secret string) ([]byte, error) {
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '-' || r == '=' {
			return -1
		}
		return r
	}, strings.ToUpper(secret))
	if clean == "" {
		return nil, errors.New("TOTP secret is empty")
	}
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return nil, errors.New("TOTP secret is not valid Base32")
	}
	if len(decoded) == 0 {
		return nil, errors.New("TOTP secret is empty")
	}
	return decoded, nil
}
