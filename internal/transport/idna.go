package transport

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// toASCII converts a lower-cased host name to its DNS form: each non-ASCII
// label becomes "xn--" + RFC 3492 punycode. It lower-cases but does not apply
// full UTS #46 mapping, so exotic input fails the LDH check instead of being
// silently rewritten. Underscores are allowed for DNS names like _dmarc.
func toASCII(host string) (string, error) {
	host = strings.NewReplacer("\u3002", ".", "\uff0e", ".", "\uff61", ".").Replace(host)
	labels := strings.Split(host, ".")
	for i, label := range labels {
		if !utf8.ValidString(label) {
			return "", errors.New("invalid UTF-8 in host")
		}
		if strings.IndexFunc(label, func(r rune) bool { return r >= 0x80 }) >= 0 {
			encoded, err := punycode(label)
			if err != nil {
				return "", err
			}
			label = "xn--" + encoded
		}
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return "", errors.New("invalid host name")
		}
		labels[i] = label
	}
	ascii := strings.Join(labels, ".")
	if len(ascii) > 253 {
		return "", errors.New("host name too long")
	}
	return ascii, nil
}

// punycode is the RFC 3492 section 6.3 encoder.
func punycode(s string) (string, error) {
	const base, tmin, tmax = 36, 1, 26
	runes := []rune(s)
	out := make([]byte, 0, len(s)+8)
	for _, r := range runes {
		if r < 0x80 {
			out = append(out, byte(r))
		}
	}
	b := len(out)
	h := b
	if b > 0 {
		out = append(out, '-')
	}
	n, delta, bias := 128, 0, 72
	for h < len(runes) {
		m := rune(utf8.MaxRune + 1)
		for _, r := range runes {
			if int(r) >= n && r < m {
				m = r
			}
		}
		if int(m)-n > (1<<31-1-delta)/(h+1) {
			return "", errors.New("punycode overflow")
		}
		delta += (int(m) - n) * (h + 1)
		n = int(m)
		for _, r := range runes {
			if int(r) < n {
				delta++
			}
			if int(r) != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := min(max(k-bias, tmin), tmax)
				if q < t {
					break
				}
				out = append(out, punyDigit(t+(q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			out = append(out, punyDigit(q))
			bias = punyAdapt(delta, h+1, h == b)
			delta = 0
			h++
		}
		delta++
		n++
	}
	return string(out), nil
}

func punyDigit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

func punyAdapt(delta, points int, first bool) int {
	if first {
		delta /= 700
	} else {
		delta /= 2
	}
	delta += delta / points
	k := 0
	for delta > (36-1)*26/2 {
		delta /= 36 - 1
		k += 36
	}
	return k + 36*delta/(delta+38)
}
