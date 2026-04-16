#pragma once
#include <windows.h>

struct kerneloffsets {
	UINT64 EP_ActiveProcessLinks;
	UINT64 EP_ThreadListHead;
	UINT64 EP_Token;
	UINT64 EP_UniqueProcessId;

	UINT64 ET_Cid;

	UINT64 ET_ThreadListEntry;
	UINT64 KT_StackBase;
	UINT64 KiApcInterruptOffset;

	UINT64 GADGET_pop_rcx_ret;
	UINT64 GADGET_jmp_rax;
};
bool initoffset(kerneloffsets& offsets);
