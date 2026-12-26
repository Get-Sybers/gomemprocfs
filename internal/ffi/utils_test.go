//go:build !race

// The race detector brings Go's pointer checks with it. They refuse a uintptr that
// leads into Go's own memory, and that is what stands in for the library's here.

package ffi

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unsafe"
)

// library keeps memory in its place, as the library's is. A small slice would lie on
// the stack, which Go moves without a thought for a uintptr that points there.
var library any

// FuzzStrings: a C string is its bytes up to the first null, whether it is found
// by its address or in a field of fixed size. What the field had before the
// string was written to it is behind that null, and no part of it.
func FuzzStrings(f *testing.F) {
	f.Add([]byte("explorer.exe"))                    // fills its field: no null
	f.Add([]byte("svchost.exe\x00\x00\x00\x00\x00")) // padded
	f.Add([]byte("lsass.exe\x00plorer.exe\x00"))     // written over a longer one
	f.Add([]byte("\x00"))
	f.Add([]byte("S\xc3\xbcd\xff\x00"))
	f.Fuzz(func(t *testing.T, field []byte) {
		want, _, _ := bytes.Cut(field, []byte{0})
		if got := ByteSliceToString(field); got != string(want) {
			t.Errorf("ByteSliceToString(%q) = %q, want %q", field, got, want)
		}
		terminated := append(bytes.Clone(field), 0)
		library = terminated
		if got := CStringToGo(uintptr(unsafe.Pointer(&terminated[0]))); got != string(want) {
			t.Errorf("CStringToGo(%q) = %q, want %q", terminated, got, want)
		}
	})
}

// FuzzFAM: the entries behind a header are the bytes that lie there, one entry
// after the other, as many as the header counts.
func FuzzFAM(f *testing.F) {
	type entry struct {
		Va  uint64
		Cb  uint32
		Tag [4]byte
	}
	type header struct {
		Version, Reserved, Reserved2, Count uint32
	}
	const headerSize, entrySize = 16, 16
	f.Add([]byte("version.reserveda first entry...a second entry..and half"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) < headerSize {
			return
		}
		count := (len(raw) - headerSize) / entrySize
		// in memory that is aligned as the library's is, and has room for nothing else
		words := make([]uint64, (headerSize+count*entrySize)/8)
		library = words
		for i := range words {
			words[i] = binary.LittleEndian.Uint64(raw[8*i:])
		}
		entries := FAM[header, entry]((*header)(unsafe.Pointer(&words[0])), count)
		if len(entries) != count {
			t.Fatalf("%d entries, the header counts %d", len(entries), count)
		}
		for i, e := range entries {
			at := raw[headerSize+i*entrySize:]
			if e.Va != binary.LittleEndian.Uint64(at) || e.Cb != binary.LittleEndian.Uint32(at[8:]) || !bytes.Equal(e.Tag[:], at[12:16]) {
				t.Errorf("entry %d is %+v, the memory % x", i, e, at[:entrySize])
			}
		}
	})
}
