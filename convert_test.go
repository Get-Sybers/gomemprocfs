//go:build !race

// The race detector brings Go's pointer checks with it. They refuse a uintptr that
// leads into Go's own memory, and that is what stands in for the library's here.

package memprocfs

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"strings"
	"testing"
	"unsafe"
)

// place is where vmmdll.h of MemProcFS 5.18.10 has a member of a structure: at a
// byte offset, from a bit of the number there on, so many bits wide.
type place struct{ off, shift, width int }

// The place that each public field is taken from. The names are the public ones.
var (
	processPlaces = map[string]place{
		"Magic": {0, 0, 64}, "Version": {8, 0, 16}, "Size": {10, 0, 16}, "MemoryModel": {12, 0, 32}, "SystemType": {16, 0, 32},
		"IsUserOnly": {20, 0, 32}, "PID": {24, 0, 32}, "ParentPID": {28, 0, 32}, "State": {32, 0, 32}, "NameRaw": {36, 0, 8 * 16},
		"NameLongRaw": {52, 0, 8 * 64}, "DTB": {120, 0, 64}, "UserDTB": {128, 0, 64}, "Win.EPROCESS": {136, 0, 64}, "Win.PEB": {144, 0, 64},
		"Win.Reserved1": {152, 0, 64}, "Win.IsWow64": {160, 0, 32}, "Win.PEB32": {164, 0, 32}, "Win.SessionID": {168, 0, 32},
		"Win.LUID": {176, 0, 64}, "Win.SIDRaw": {184, 0, 8 * 260}, "Win.IntegrityLevel": {444, 0, 32},
	}
	modulePlaces = map[string]place{
		"BaseAddress": {0, 0, 64}, "EntryPoint": {8, 0, 64}, "ImageSize": {16, 0, 32}, "IsWow64": {20, 0, 32}, "Type": {48, 0, 32},
		"FileSize": {52, 0, 32}, "SectionCount": {56, 0, 32}, "ExportCount": {60, 0, 32}, "ImportCount": {64, 0, 32},
	}
	moduleDebugPlaces = map[string]place{"Age": {0, 0, 32}, "Guid": {8, 0, 8 * 16}}
	vadPlaces         = map[string]place{
		"Start": {0, 0, 64}, "End": {8, 0, 64}, "VadAddress": {16, 0, 64}, "VadType": {24, 0, 3}, "Protection": {24, 3, 5}, "IsImage": {24, 8, 1},
		"IsFile": {24, 9, 1}, "IsPageFile": {24, 10, 1}, "IsPrivateMemory": {24, 11, 1}, "IsTeb": {24, 12, 1}, "IsStack": {24, 13, 1},
		"HeapNum": {24, 16, 7}, "IsHeap": {24, 23, 1}, "CommitCharge": {28, 0, 31}, "IsCommitted": {28, 31, 1}, "PrototypePteSize": {36, 0, 32},
		"PrototypePte": {40, 0, 64}, "Subsection": {48, 0, 64}, "FileObject": {72, 0, 64}, "VadExPages": {80, 0, 32}, "VadExPagesBase": {84, 0, 32},
	}
	handlePlaces = map[string]place{
		"Object": {0, 0, 64}, "Handle": {8, 0, 32}, "GrantedAccess": {12, 0, 24}, "TypeIndex": {12, 24, 8}, "HandleCount": {16, 0, 64},
		"PointerCount": {24, 0, 64}, "ObjectCreateInfo": {32, 0, 64}, "SecurityDescriptor": {40, 0, 64}, "PID": {60, 0, 32}, "PoolTag": {64, 0, 32},
	}
	iatPlaces = map[string]place{
		"FunctionAddress": {0, 0, 64}, "Thunk.Is32Bit": {32, 0, 32}, "Thunk.Hint": {36, 0, 16}, "Thunk.RvaFirstThunk": {40, 0, 32},
		"Thunk.RvaOriginalFirstThunk": {44, 0, 32}, "Thunk.RvaNameModule": {48, 0, 32}, "Thunk.RvaNameFunction": {52, 0, 32},
	}
	pfnPlaces = map[string]place{
		"Pfn": {0, 0, 32}, "TypeExtended": {4, 0, 32}, "Pid": {8, 0, 32}, "Va": {32, 0, 64}, "VaPte": {40, 0, 64}, "OriginalPte": {48, 0, 64},
		"ReferenceCount": {56, 0, 16}, "Type": {56, 16, 3},
	}
)

// library keeps memory in its place, as the library's is, as long as an entry points
// there: Go moves its stack, and frees what it sees no pointer to, without a thought
// for a uintptr.
var library []any

// overlay is the structure that the library has at these bytes.
func overlay[T any](raw []byte) *T {
	s := new(T)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(s)), unsafe.Sizeof(*s)), raw)
	return s
}

// FuzzConvertEntries: whatever the library has in an entry, each public field is
// what the header puts at its place, a text is the C string that its pointer leads
// to, and no field is left out.
func FuzzConvertEntries(f *testing.F) {
	distinct := make([]byte, 448) // no two members are the same
	for i := range distinct {
		distinct[i] = byte(i + i/256 + 1)
	}
	f.Add(distinct, "C:\\")
	f.Add(bytes.Repeat([]byte{0xFF}, 448), "S\u00fcd\x00left over")
	f.Add([]byte{}, "")
	f.Fuzz(func(t *testing.T, raw []byte, text string) {
		raw = append(raw[:len(raw):len(raw)], make([]byte, 448)...) // the longest of the structures
		library = nil
		cString := func(field string) uintptr {
			b := append([]byte(text+field), 0)
			library = append(library, b)
			return uintptr(unsafe.Pointer(&b[0]))
		}
		var check func(in string, v reflect.Value, places map[string]place)
		check = func(in string, v reflect.Value, places map[string]place) {
			for i := range v.NumField() {
				name, got := in+v.Type().Field(i).Name, v.Field(i)
				p, known := places[name]
				var number [8]byte
				copy(number[:], raw[p.off:])
				want := binary.LittleEndian.Uint64(number[:]) >> p.shift & (uint64(1)<<p.width - 1)
				switch {
				case strings.HasSuffix(name, "_") || got.Kind() == reflect.Pointer: // padding; a structure of its own
				case got.Kind() == reflect.Struct:
					check(name+".", got, places)
				case got.Kind() == reflect.String:
					if s, _, _ := strings.Cut(text+name, "\x00"); got.String() != s {
						t.Errorf("%s %s = %q, want %q", v.Type(), name, got, s)
					}
				case !known:
					t.Fatalf("%s %s: where does the header have it?", v.Type(), name)
				case got.Kind() == reflect.Array:
					if b := got.Slice(0, got.Len()).Bytes(); !bytes.Equal(b, raw[p.off:p.off+p.width/8]) {
						t.Errorf("%s %s = % x, want % x", v.Type(), name, b, raw[p.off:p.off+p.width/8])
					}
				case got.Kind() == reflect.Bool:
					if got.Bool() != (want != 0) {
						t.Errorf("%s %s = %v, the number is %#x", v.Type(), name, got, want)
					}
				case got.Uint() != want:
					t.Errorf("%s %s = %#x, want %#x", v.Type(), name, got.Uint(), want)
				}
			}
		}
		same := func(entry any, places map[string]place) {
			v := reflect.New(reflect.TypeOf(entry)) // addressable, for its arrays
			v.Elem().Set(reflect.ValueOf(entry))
			check("", v.Elem(), places)
		}

		process := overlay[ProcessInfo](raw)
		same(*process, processPlaces)
		short, _, _ := bytes.Cut(raw[36:52], []byte{0})
		long, _, _ := bytes.Cut(raw[52:116], []byte{0})
		if process.Name() != string(short) || process.NameLong() != string(long) {
			t.Errorf("the names in %q are %q and %q", raw[36:116], process.Name(), process.NameLong())
		}

		debug, version := overlay[moduleDebugInfoInternal](raw), &moduleVersionInfoInternal{
			UszCompanyName: cString("CompanyName"), UszFileDescription: cString("FileDescription"), UszFileVersion: cString("FileVersion"),
			UszInternalName: cString("InternalName"), UszLegalCopyright: cString("LegalCopyright"), UszOriginalFilename: cString("OriginalFilename"),
			UszProductName: cString("ProductName"), UszProductVersion: cString("ProductVersion"),
		}
		debug.UszGuid, debug.UszPdbFilename = cString("GuidString"), cString("PdbFilename")
		library = append(library, debug, version)
		module := overlay[moduleEntryInternal](raw)
		module.UszText, module.UszFullName, module.PExDebugInfo, module.PExVersionInfo = cString("Name"), cString("FullName"), 0, 0
		if m := convertModuleEntry(module); m.DebugInfo != nil || m.VersionInfo != nil {
			t.Error("information that the library did not give")
		}
		module.PExDebugInfo, module.PExVersionInfo = uintptr(unsafe.Pointer(debug)), uintptr(unsafe.Pointer(version))
		m := convertModuleEntry(module)
		same(m, modulePlaces)
		same(*m.DebugInfo, moduleDebugPlaces)
		same(*m.VersionInfo, nil)

		vad := overlay[vadEntryInternal](raw)
		vad.UszText = cString("Text")
		same(convertVadEntry(vad), vadPlaces)

		handle := overlay[handleEntryInternal](raw)
		handle.UszText, handle.UszType = cString("Text"), cString("Type")
		same(convertHandleEntry(handle), handlePlaces)

		iat := overlay[iatEntryInternal](raw)
		iat.UszFunction, iat.UszModule = cString("FunctionName"), cString("ModuleName")
		same(convertIatEntry(iat), iatPlaces)

		same(convertPfnEntry(overlay[pfnEntryInternal](raw)), pfnPlaces)
	})
}
