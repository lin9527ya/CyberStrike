package transfer

import (
	"reflect"
	"testing"
)

func TestSACKBitmapRangesAndRestart(t *testing.T) {
	s, err := NewSACK(10, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 1, 4, 8, 9} {
		if !s.Set(i) {
			t.Fatalf("set %d did not change", i)
		}
		if s.Set(i) {
			t.Fatalf("duplicate set %d changed", i)
		}
	}
	if got := s.PrefixChunks(); got != 2 {
		t.Fatalf("prefix = %d", got)
	}
	if s.Complete() || len(s.Missing()) != 5 {
		t.Fatalf("missing = %v complete=%v", s.Missing(), s.Complete())
	}
	wantRanges := [][2]int{{0, 2}, {4, 5}, {8, 10}}
	if !reflect.DeepEqual(s.Ranges(), wantRanges) {
		t.Fatalf("ranges = %v", s.Ranges())
	}
	restored, err := DecodeSACK(10, 1024, s.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restored.Ranges(), wantRanges) || !restored.Has(8) {
		t.Fatalf("restored SACK = %v", restored.Ranges())
	}
	fromRanges, err := SACKFromRanges(10, 1024, wantRanges)
	if err != nil || !reflect.DeepEqual(fromRanges.Missing(), s.Missing()) {
		t.Fatalf("from ranges = %v err=%v", fromRanges.Missing(), err)
	}
	if !reflect.DeepEqual(s.MissingRanges(), [][2]int{{2, 4}, {5, 8}}) {
		t.Fatalf("missing ranges = %v", s.MissingRanges())
	}
	if _, err := DecodeSACK(10, 1024, "AAAA"); err == nil {
		t.Fatal("short bitmap accepted")
	}
	if _, err := SACKFromRanges(3, 1, [][2]int{{2, 4}}); err == nil {
		t.Fatal("out of range accepted")
	}
}

func TestSACKLegacyPrefixAndComplete(t *testing.T) {
	s, _ := NewSACK(4, 65536)
	s.MarkPrefix(150000)
	if s.PrefixChunks() != 3 || !s.Has(2) || s.Has(3) {
		t.Fatalf("prefix migration wrong: %v", s.Missing())
	}
	s.Set(3)
	if !s.Complete() || len(s.Missing()) != 0 || len(s.Ranges()) != 1 {
		t.Fatalf("complete state wrong: %v", s.Ranges())
	}
}

func TestSACKWireBytesRoundTrip(t *testing.T) {
	s, err := NewSACK(10, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 3, 7, 9} {
		s.Set(i)
	}
	raw := s.Bytes()
	if len(raw) != 2 || raw[0] != 0x89 || raw[1] != 0x02 {
		t.Fatalf("raw bitmap = %x, want 8902", raw)
	}
	restored, err := SACKFromBytes(10, 1024, raw)
	if err != nil {
		t.Fatal(err)
	}
	if restored.PrefixChunks() != 1 || !restored.Has(3) || restored.Has(1) || !restored.Has(9) {
		t.Fatalf("restored bitmap = %x", restored.Bytes())
	}
	// Bytes returns a copy: mutating it must not change the SACK.
	raw[0] = 0xff
	if !s.Has(0) || s.Has(1) {
		t.Fatal("SACK internal bitmap was aliased")
	}
	empty, err := SACKFromBytes(10, 1024, nil)
	if err != nil || empty.Complete() || len(empty.Missing()) != 10 {
		t.Fatalf("empty SACK = %v err=%v", empty, err)
	}
	if _, err := SACKFromBytes(10, 1024, []byte{1}); err == nil {
		t.Fatal("short bitmap accepted")
	}
}
