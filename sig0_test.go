package dns

import (
	"crypto"
	"encoding/binary"
	"testing"
	"time"
)

func TestSIG0(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping test in short mode.")
	}
	m := new(Msg)
	m.SetQuestion("example.org.", TypeSOA)
	for _, alg := range []uint8{ECDSAP256SHA256, ECDSAP384SHA384, RSASHA1, RSASHA256, RSASHA512, ED25519} {
		algstr := AlgorithmToString[alg]
		keyrr := new(KEY)
		keyrr.Hdr.Name = algstr + "."
		keyrr.Hdr.Rrtype = TypeKEY
		keyrr.Hdr.Class = ClassINET
		keyrr.Algorithm = alg
		keysize := 512
		switch alg {
		case ECDSAP256SHA256, ED25519:
			keysize = 256
		case ECDSAP384SHA384:
			keysize = 384
		case RSASHA1, RSASHA256, RSASHA512:
			keysize = 1024
		}
		pk, err := keyrr.Generate(keysize)
		if err != nil {
			t.Errorf("failed to generate key for %q: %v", algstr, err)
			continue
		}
		now := uint32(time.Now().Unix())
		sigrr := new(SIG)
		sigrr.Hdr.Name = "."
		sigrr.Hdr.Rrtype = TypeSIG
		sigrr.Hdr.Class = ClassANY
		sigrr.Algorithm = alg
		sigrr.Expiration = now + 300
		sigrr.Inception = now - 300
		sigrr.KeyTag = keyrr.KeyTag()
		sigrr.SignerName = keyrr.Hdr.Name
		mb, err := sigrr.Sign(pk.(crypto.Signer), m)
		if err != nil {
			t.Errorf("failed to sign message using %q: %v", algstr, err)
			continue
		}
		m := new(Msg)
		if err := m.Unpack(mb); err != nil {
			t.Errorf("failed to unpack message signed using %q: %v", algstr, err)
			continue
		}
		if len(m.Extra) != 1 {
			t.Errorf("missing SIG for message signed using %q", algstr)
			continue
		}
		var sigrrwire *SIG
		switch rr := m.Extra[0].(type) {
		case *SIG:
			sigrrwire = rr
		default:
			t.Errorf("expected SIG RR, instead: %v", rr)
			continue
		}
		for _, rr := range []*SIG{sigrr, sigrrwire} {
			id := "sigrr"
			if rr == sigrrwire {
				id = "sigrrwire"
			}
			if err := rr.Verify(keyrr, mb); err != nil {
				t.Errorf("failed to verify %q signed SIG(%s): %v", algstr, id, err)
				continue
			}
		}
		mb[13]++
		if err := sigrr.Verify(keyrr, mb); err == nil {
			t.Errorf("verify succeeded on an altered message using %q", algstr)
			continue
		}
		sigrr.Expiration = 2
		sigrr.Inception = 1
		mb, _ = sigrr.Sign(pk.(crypto.Signer), m)
		if err := sigrr.Verify(keyrr, mb); err == nil {
			t.Errorf("verify succeeded on an expired message using %q", algstr)
			continue
		}
	}
}

func TestSIG0ECDSASignatureLength(t *testing.T) {
	m := new(Msg)
	m.SetQuestion("example.org.", TypeSOA)

	keyrr := new(KEY)
	keyrr.Hdr.Name = "example.org."
	keyrr.Hdr.Rrtype = TypeKEY
	keyrr.Hdr.Class = ClassINET
	keyrr.Algorithm = ECDSAP256SHA256
	pk, err := keyrr.Generate(256)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	now := uint32(time.Now().Unix())
	sigrr := new(SIG)
	sigrr.Hdr.Name = "."
	sigrr.Hdr.Rrtype = TypeSIG
	sigrr.Hdr.Class = ClassANY
	sigrr.Algorithm = ECDSAP256SHA256
	sigrr.Expiration = now + 300
	sigrr.Inception = now - 300
	sigrr.KeyTag = keyrr.KeyTag()
	sigrr.SignerName = keyrr.Hdr.Name
	mb, err := sigrr.Sign(pk.(crypto.Signer), m)
	if err != nil {
		t.Fatalf("failed to sign message: %v", err)
	}
	if err := sigrr.Verify(keyrr, mb); err != nil {
		t.Fatalf("failed to verify signed message: %v", err)
	}

	signature, err := fromBase64([]byte(sigrr.Signature))
	if err != nil {
		t.Fatal(err)
	}
	if len(signature) != 64 {
		t.Fatalf("got a %d octet signature, expected 64", len(signature))
	}

	// Same r and s, written with a leading zero octet each. RFC 6605,
	// Section 4 only allows the 64 octet form.
	padded := make([]byte, 0, 66)
	padded = append(padded, 0)
	padded = append(padded, signature[:32]...)
	padded = append(padded, 0)
	padded = append(padded, signature[32:]...)

	sigrr.Signature = toBase64(padded)
	mb = append(mb[:len(mb)-len(signature):len(mb)-len(signature)], padded...)
	// Grow the SIG RDLENGTH by the two octets added above.
	rdoff := len(mb) - Len(sigrr) + 1 + 2 + 2 + 4
	binary.BigEndian.PutUint16(mb[rdoff:], binary.BigEndian.Uint16(mb[rdoff:])+2)

	if err := sigrr.Verify(keyrr, mb); err != ErrSig {
		t.Errorf("verifying a 66 octet signature returned %v, expected %v", err, ErrSig)
	}
}
