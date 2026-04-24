#pragma once
#include "global.h"
UINT64 getpteaddr(UINT64 virtualAddress, UINT64 pteBase);
UINT64 getbase(VulnerableDriver& driver, const kerneloffsets& offsets);
NTSTATUS ExecuteKernelFunction(VulnerableDriver& driver, UINT64 arg1, UINT64 arg2, UINT64 arg3, UINT64 arg4, UINT64 target_function_rva, const kerneloffsets& offsets);
void CloneSSDTPage(VulnerableDriver& driver, UINT64 original_page_va, void* shadow_page);
void PatchShadowSSDT(UINT64 ntobase, UINT64 kesdtbase, UINT64 entry_virtual_address, UINT64 original_page_va, void* shadow_page, UINT64 target_function_rva, UINT32 sysno);
void SwapPTE(VulnerableDriver& driver, UINT64 original_pte_addr, UINT64 shadow_pte_addr, UINT64& orig_pte_val);
NTSTATUS TriggerPayload(UINT64 arg1, UINT64 arg2, UINT64 arg3, UINT64 arg4, UINT32 sysno);

void FreezeProcess(VulnerableDriver& driver, UINT64 pid, const kerneloffsets& offsets);
void UnfreezeProcess(VulnerableDriver& driver, UINT64 pid, const kerneloffsets& offsets);
