package ffi

import (
	"bytes"
	"unsafe"
)

// FAM accesses a Flexible Array Member that immediately follows struct P in memory.
func FAM[P, T any](baseStruct *P, count int) []T {
	headerSize := unsafe.Sizeof(*baseStruct)
	sliceStart := uintptr(unsafe.Pointer(baseStruct)) + headerSize
	return unsafe.Slice((*T)(unsafe.Pointer(sliceStart)), count)
}

// CStringToGo converts a null-terminated C string pointer to a Go string.
func CStringToGo(ptr uintptr) string {
	if ptr == 0 {
		return ""
	}
	var length int
	for *(*byte)(unsafe.Pointer(ptr + uintptr(length))) != 0 {
		length++
	}
	return string(unsafe.Slice((*byte)(unsafe.Pointer(ptr)), length))
}

// ByteSliceToString converts a C string in a buffer of fixed size to a Go string:
// it ends at the first null, or with the buffer. What lies behind that null is
// left over from before.
func ByteSliceToString(b []byte) string {
	text, _, _ := bytes.Cut(b, []byte{0})
	return string(text)
}
