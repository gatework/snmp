package driver

import "testing"

func TestDecodeTypes(t *testing.T) {
	x, e := Text(Value{Kind: Octets, Bytes: []byte("a\nb")})
	if e != nil || x != "a b" {
		t.Fatal(x, e)
	}
	if _, e := Text(Value{Kind: Octets, Bytes: []byte{255}}); e == nil {
		t.Fatal("invalid UTF-8")
	}
	m, e := MAC(Value{Kind: Octets, Bytes: []byte{0, 1, 2, 3, 4, 5}})
	if e != nil || m.String() != "00:01:02:03:04:05" {
		t.Fatal(m, e)
	}
	if _, e := MAC(Value{Kind: Octets, Bytes: []byte{1}}); e == nil {
		t.Fatal("invalid MAC")
	}
	a, e := IP(Value{Kind: Address, Bytes: []byte{192, 0, 2, 1}})
	if e != nil || a.String() != "192.0.2.1" {
		t.Fatal(a, e)
	}
	if _, e := IP(Value{Kind: Octets, Bytes: []byte{1}}); e == nil {
		t.Fatal("invalid IP")
	}
	if _, e := IP(Value{Kind: Integer}); e == nil {
		t.Fatal("invalid type")
	}
}
