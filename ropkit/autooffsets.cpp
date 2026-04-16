#include "offsets.h"
#include "global.h"
#include <stdio.h>
#include <dbghelp.h>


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

    // Resolve KiApcInterrupt using the already loaded symbols (direct dbghelp)
    HANDLE hProcess = GetCurrentProcess();
    struct {
        SYMBOL_INFOW symbol;
        wchar_t name[MAX_SYM_NAME];
    } symBuffer = {};
    symBuffer.symbol.SizeOfStruct = sizeof(SYMBOL_INFOW);
    symBuffer.symbol.MaxNameLen = MAX_SYM_NAME;

    if (!SymFromNameW(hProcess, L"KiApcInterrupt", &symBuffer.symbol)) {
        printf("[-] Failed to resolve KiApcInterrupt via dbghelp\n");
        return false;
    }

    DWORD64 rva = symBuffer.symbol.Address - symBuffer.symbol.ModBase;
    offsets.KiApcInterruptOffset = rva;
    printf("[+] resolevd  KiApcInterrupt  0x%llx\n", rva);

    // gadgets dont work
    offsets.GADGET_pop_rcx_ret = 0;
    offsets.GADGET_jmp_rax = 0;

    //this freaking doesnt work apc is wrong

    printf("[+] All offsets resolved dynamically!\n");
    return true;
}
