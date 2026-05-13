#pragma once
#include <windows.h>

class VulnerableDriver;

struct kerneloffsets {
	UINT64 EP_ActiveProcessLinks;
	UINT64 EP_ThreadListHead;
	UINT64 EP_Token;
	UINT64 EP_UniqueProcessId;
	UINT64 EP_PS_PROTECTION;
	UINT64 EP_SignatureLevel;
	UINT64 EP_SectionSignatureLevel;

	UINT64 ET_Cid;
	UINT64 ET_ThreadListEntry;
	UINT64 KT_SuspendCount;
	UINT64 KT_StackBase;
	UINT64 MI_PageLists;
	UINT64 KT_TrapFrame;

	UINT64 ObjectTypeCallbackList;

	UINT64 KiApcInterruptBase;
	UINT64 ZwTerminateThreadOffset;
	UINT64 ZwOpenFile;
	UINT64 PsInitialSystemProcess;
	UINT64 KeServiceDescriptorTable;
	UINT64 PsSuspendProcess;
	UINT64 MiGetPteAddress;
	UINT64 PsResumeProcess;
	UINT64 PsSetCreateProcessNotifyRoutine;
	UINT64 PspCreateProcessNotifyRoutine;
	UINT64 PsLoadedModuleList;
	UINT64 PspCreateThreadNotifyRoutine;
	UINT64 PspLoadImageNotifyRoutine;
	UINT64 PsProcessType;
	UINT64 KeBugCheckCallbackListHead;
	UINT64 IopNotifyShutdownQueueHead;
	UINT64 ObpList;
	UINT64 EtwTiLogReadWriteVm;
	UINT64 FltpFilterListHead;

	UINT64 g_CiOptions;

	UINT32 Syscall_NtSetQuotaInformationFile;


	UINT64 NTOSKRNLbase;
	UINT64 NTOSKRNLdata;
	UINT64 nvlddmkmbase;

	UINT64 GADGET_pop_rcx_ret;
	UINT64 GADGET_pop_rdx_ret;
	UINT64 GADGET_pop_rax_ret;
	UINT64 GADGET_call_rax;
	UINT64 GADGET_jmp_rax;
	UINT64 GADGET_ret;
	UINT64 GADGET_pop_rsp_ret;
};


