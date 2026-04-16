#include "offsets.h"
#include "global.h"
#include <stdio.h>
#include "../NTKernelWalkerLib/SymbolResolver.hpp"

#define HARDCODED_KIAPCINTERRUPT_RVA 0x6aeb1b

bool initoffset(kerneloffsets& offsets) {
    ntstructs::NtoskrnlStructWalker w;

    printf("[*] Downloading/Parsing ntoskrnl.exe PDB symbols...\n");
    if (!w.Initialize()) {
        printf("[-] Failed to initialize PDB walker.\n");
        return false;
    }

    auto apl = w.GetField("_EPROCESS", "ActiveProcessLinks");
    if (apl) offsets.EP_ActiveProcessLinks = apl->offset;
    else { printf("[-] Failed to resolve _EPROCESS.ActiveProcessLinks\n"); return false; }

    auto upi = w.GetField("_EPROCESS", "UniqueProcessId");
    if (upi) offsets.EP_UniqueProcessId = upi->offset;
    else { printf("[-] Failed to resolve _EPROCESS.UniqueProcessId\n"); return false; }

    auto tlh = w.GetField("_EPROCESS", "ThreadListHead");
    if (tlh) offsets.EP_ThreadListHead = tlh->offset;
    else { printf("[-] Failed to resolve _EPROCESS.ThreadListHead\n"); return false; }

    auto to = w.GetField("_EPROCESS", "Token");
    if (to) offsets.EP_Token = to->offset;
    else { printf("[-] Failed to resolve _EPROCESS.Token\n"); return false; }

    auto tle = w.GetField("_ETHREAD", "ThreadListEntry");
    if (tle) offsets.ET_ThreadListEntry = tle->offset;
    else { printf("[-] Failed to resolve _ETHREAD.ThreadListEntry\n"); return false; }

    auto cid = w.GetField("_ETHREAD", "Cid");
    if (cid) offsets.ET_Cid = cid->offset;
    else { printf("[-] Failed to resolve _ETHREAD.Cid\n"); return false; }

    auto ksb = w.GetField("_KTHREAD", "StackBase");
    if (ksb) offsets.KT_StackBase = ksb->offset;
    else { printf("[-] Failed to resolve _KTHREAD.StackBase\n"); return false; }





    printf("[+] All offsets resolved dynamically!\n");
    return true;
}
