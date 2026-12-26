package memprocfs

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// layouts is how a C compiler lays out the structures of vmmdll.h (MemProcFS 5.18.10)
// on a 64-bit machine: the size of each, which is where the entries behind a list's
// header start and the step from one entry to the next, and the offset of every
// member that is read, by the name it has here. The members of the last ones are
// checked by FuzzConvertEntries.
var layouts = []struct {
	mirror  any
	size    uintptr
	members string
}{
	{eatEntryInternal{}, 40, "VaFunction 0 DwOrdinal 8 OFunctionsArray 12 ONamesArray 16 UszFunction 24 UszForwardedFunction 32"},
	{eatMapInternal{}, 72, "DwVersion 0 DwOrdinalBase 4 CNumberOfNames 8 CNumberOfFunctions 12 CNumberOfForwardedFunctions 16 VaModuleBase 32 VaAddressOfFunctions 40 VaAddressOfNames 48 PbMultiText 56 CbMultiText 64 CMap 68"},
	{handleListInternal{}, 40, "Version 0 PbMultiText 24 CbMultiText 32 CMap 36"},
	{heapAllocEntryInternal{}, 16, "Va 0 Cb 8 Tp 12"},
	{heapAllocListInternal{}, 56, "Version 0 CMap 48"},
	{heapEntryInternal{}, 24, "Va 0 Tp 8 Is32Bit 12 IHeap 16 DwHeapNum 20"},
	{heapListInternal{}, 48, "Version 0 PSegments 32 CSegments 40 CMap 44"},
	{heapSegmentInternal{}, 16, "Va 0 Cb 8 TpIHeap 12"},
	{iatMapInternal{}, 48, "DwVersion 0 VaModuleBase 24 PbMultiText 32 CbMultiText 40 CMap 44"},
	{kdeviceEntryInternal{}, 56, "Va 0 IDepth 8 DwDeviceType 12 UszDeviceType 16 VaDriverObject 24 VaAttachedDevice 32 VaFileSystemDevice 40 UszVolumeInfo 48"},
	{kdeviceListInternal{}, 40, "DwVersion 0 PbMultiText 24 CbMultiText 32 CMap 36"},
	{kdriverEntryInternal{}, 280, "Va 0 VaDriverStart 8 CbDriverSize 16 VaDeviceObject 24 UszName 32 UszPath 40 UszServiceKey 48 MajorFunction 56"},
	{kdriverListInternal{}, 40, "DwVersion 0 PbMultiText 24 CbMultiText 32 CMap 36"},
	{kobjectEntryInternal{}, 48, "Va 0 VaParent 8 CvaChild 20 PvaChild 24 UszName 32 UszType 40"},
	{kobjectListInternal{}, 40, "DwVersion 0 PbMultiText 24 CbMultiText 32 CMap 36"},
	{moduleListInternal{}, 40, "Version 0 PbMultiText 24 CbMultiText 32 CMap 36"},
	{moduleVersionInfoInternal{}, 64, "UszCompanyName 0 UszFileDescription 8 UszFileVersion 16 UszInternalName 24 UszLegalCopyright 32 UszOriginalFilename 40 UszProductName 48 UszProductVersion 56"},
	{netAddrInternal{}, 32, "FValid 0 Port 6 PbAddr 8 UszText 24"},
	{netEntryInternal{}, 128, "DwPID 0 DwState 4 AF 14 Src 16 Dst 48 VaObj 80 FtTime 88 DwPoolTag 96 UszText 104"},
	{netListInternal{}, 24, "Version 0 PbMultiText 8 CbMultiText 16 CMap 20"},
	{pfnListInternal{}, 32, "Version 0 CMap 24"},
	{physMemEntryInternal{}, 16, "Pa 0 Cb 8"},
	{physMemListInternal{}, 32, "DwVersion 0 CMap 24"},
	{poolEntryInternal{}, 24, "Va 0 DwTag 8 FAlloc 13 TpPool 14 TpSS 15 Cb 16"},
	{poolListInternal{}, 56, "DwVersion 0 CbTotal 28 PiTag2Map 32 PTag 40 CTag 48 CMap 52"},
	{pteEntryInternal{}, 48, "VaBase 0 CPages 8 FPage 16 FWoW64 24 UszText 32 CSoftware 44"},
	{pteListInternal{}, 40, "Version 0 PbMultiText 24 CbMultiText 32 CMap 36"},
	{registryHiveInfoInternal{}, 640, "Magic 0 Version 8 Size 10 VaCMHIVE 64 VaHBASE_BLOCK 72 Length 80 NameRaw 84 NameShortRaw 212 PathRaw 245"},
	{serviceEntryInternal{}, 112, "VaObj 0 DwOrdinal 8 DwStartType 12 ServiceStatus 16 UszServiceName 48 UszDisplayName 56 UszPath 64 UszUserTp 72 UszUserAcct 80 UszImagePath 88 DwPID 96"},
	{serviceListInternal{}, 40, "DwVersion 0 PbMultiText 24 CbMultiText 32 CMap 36"},
	{threadCallstackEntryInternal{}, 56, "Index 0 FRegPresent 4 VaRetAddr 8 VaRSP 16 VaBaseSP 24 CbDisplacement 36 UszModule 40 UszFunction 48"},
	{threadCallstackInternal{}, 64, "DwVersion 0 DwPID 28 DwTID 32 CbText 36 UszText 40 PbMultiText 48 CbMultiText 56 CMap 60"},
	{threadEntryInternal{}, 192, "DwTID 0 DwPID 4 DwExitStatus 8 BState 12 BRunning 13 BPriority 14 BBasePriority 15 VaETHREAD 16 VaTeb 24 FtCreateTime 32 FtExitTime 40 VaStartAddress 48 VaStackBaseUser 56 VaStackLimitUser 64 VaStackBaseKernel 72 VaStackLimitKernel 80 VaTrapFrame 88 VaRIP 96 VaRSP 104 QwAffinity 112 DwUserTime 120 DwKernelTime 124 BSuspendCount 128 BWaitReason 129 VaImpersonationToken 176 VaWin32StartAddress 184"},
	{threadListInternal{}, 40, "Version 0 CMap 36"},
	{unloadedModuleEntryInternal{}, 48, "VaBase 0 CbImageSize 8 FWoW64 12 UszText 16 DwCheckSum 28 DwTimeDateStamp 32 FtUnload 40"},
	{unloadedModuleListInternal{}, 40, "Version 0 PbMultiText 24 CbMultiText 32 CMap 36"},
	{userEntryInternal{}, 40, "UszText 8 VaRegHive 16 UszSID 24"},
	{userListInternal{}, 40, "DwVersion 0 PbMultiText 24 CbMultiText 32 CMap 36"},
	{vadExEntryInternal{}, 64, "Tp 0 IPML 4 PteFlags 5 Va 8 Pa 16 Pte 24 ProtoReserved 32 ProtoTp 36 ProtoPa 40 ProtoPte 48 VaVadBase 56"},
	{vadExListInternal{}, 24, "Version 0 CMap 20"},
	{vadListInternal{}, 40, "Version 0 CPage 20 PbMultiText 24 CbMultiText 32 CMap 36"},
	{vfsFileListBlobEntryInternal{}, 48, "OuszName 0 CbFileSize 8 ExInfo 16"},
	{vfsFileListBlobInternal{}, 56, "DwVersion 0 CbStruct 4 CFileEntry 8 CbMultiText 12 UszMultiText 16"},
	{vfsFileListExInfoInternal{}, 32, "DwVersion 0 FCompressed 4 QwCreationTime 8 QwLastAccessTime 16 QwLastWriteTime 24"},
	{vmEntryInternal{}, 64, "HVM 0 UszName 8 GpaMax 16 Tp 24 FActive 28 FReadOnly 32 FPhysicalOnly 36 DwPartitionID 40 DwVersionBuild 44 TpSystem 48 DwParentVmmMount 52 DwVmMemPID 56"},
	{vmListInternal{}, 40, "Version 0 PbMultiText 24 CbMultiText 32 CMap 36"},
	{winThunkInfoInternal{}, 40, "FValid 0 F32 4 VaThunk 8 VaFunction 16 VaNameModule 24 VaNameFunction 32"},
	{ServiceStatus{}, 28, "ServiceType 0 CurrentState 4 ControlsAccepted 8 Win32ExitCode 12 ServiceSpecificExitCode 16 CheckPoint 20 WaitHint 24"},
	{ProcessInfo{}, 448, ""},
	{moduleEntryInternal{}, 112, ""},
	{moduleDebugInfoInternal{}, 40, ""},
	{vadEntryInternal{}, 96, ""},
	{handleEntryInternal{}, 104, ""},
	{iatEntryInternal{}, 56, ""},
	{pfnEntryInternal{}, 96, ""},
}

// The structures are read straight out of the library's memory: one member that is
// missing here moves all of those behind it.
func TestTheMirrorsHaveTheLibrarysLayout(t *testing.T) {
	for _, c := range layouts {
		mirror := reflect.TypeOf(c.mirror)
		var members []string
		for i := range mirror.NumField() {
			if f := mirror.Field(i); !strings.HasPrefix(f.Name, "_") {
				members = append(members, fmt.Sprint(f.Name, " ", f.Offset))
			}
		}
		if got := strings.Join(members, " "); mirror.Size() != c.size || got != c.members && c.members != "" {
			t.Errorf("%s has %d bytes: %s\nthe header has %d: %s", mirror.Name(), mirror.Size(), got, c.size, c.members)
		}
	}
}
