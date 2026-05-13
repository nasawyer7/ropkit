
#include "kit.h"
#include "offsets.h"
#include <stdio.h>
#include "NtoskrnlStructs.hpp"
#include "GadgetEngine.h"
#include "SymbolResolver.hpp"


#define RESOLVE_FIELD(struct_name, field_name, target_var) \
    if (!ResolveField(struct_name, field_name, offsets.target_var)) { \
        printf("[!] Failed to resolve " struct_name "->" field_name "\n"); \
        return false; \
    }

#define RESOLVE_SYM(name, target_var) \
    if (auto sym = GetSymbolInfo(ctx, name)) { \
        offsets.target_var = sym->rva; \
        printf("[+] " name " : 0x%llx\n", sym->rva); \
    } else { \
        printf("[!] Failed to resolve symbol: " name "\n"); \
        return false; \
    }

#define GetGadget(query, target_var, needRet) \
    { \
        auto hits = FindGadgetByText(img, query, needRet); \
        if (!hits.empty()) { \
            target_var = hits[0]; \
            printf("[+] Gadget ('%s') = 0x%llx\n", query, target_var); \
        } else { \
            printf("[!] Failed to find gadget: %s\n", query); \
        } \
    }


bool Kit::initoffset(char option) {
    if (option == 'r') { //rop finder
        printf("Initializating rop gadget finder...\n");
        if (offsets.GADGET_ret) {
            printf("already initialized.\n");
            return true;
        }

        ImageMapping img{};
        if (!MapImageFile(kDefaultNtosPath, img)) return false;

        GetGadget("pop rcx ; ret", offsets.GADGET_pop_rcx_ret, false);
        GetGadget("pop rdx ; ret", offsets.GADGET_pop_rdx_ret, false);
        GetGadget("pop rax ; ret", offsets.GADGET_pop_rax_ret, false);
        GetGadget("jmp rax", offsets.GADGET_jmp_rax, false);
        GetGadget("ret", offsets.GADGET_ret, false);

        UnmapImageFile(img);
        return true;
    }

    if (option == 'f') { //call rax for frame finder
        printf("Initializating (semi speedy) stack frame finder ...\n");
        if (offsets.GADGET_pop_rsp_ret) {
            printf("already initialized.\n");
            return true;
        }

        ImageMapping img{};
        if (!MapImageFile(kDefaultNtosPath, img)) return false;

        offsets.NTOSKRNLdata = GetSectionRva(img, ".data");
        printf(".data section offset found at: %llx\n", offsets.NTOSKRNLdata);

        GetGadget("jmp rax", offsets.GADGET_jmp_rax, false);
        GetGadget("pop rsp; ret", offsets.GADGET_pop_rsp_ret, false);
        UnmapImageFile(img);
        return true;
    }


    if (option == 'd') { //init cidll for driver signing enforcement disabling
        if (offsets.g_CiOptions) {
            printf("DSE already initialized.\n");
            return true;
        }

        SymbolContext ctx{};

        ctx.process = (HANDLE)(UINT_PTR)0xBADBADBB; //stupid fake handle uhg this is annoying //supid compiler errors

        SymSetOptions(SYMOPT_DEFERRED_LOADS | SYMOPT_UNDNAME);
        SymInitializeW(ctx.process, L"srv*C:\\symbols*https://msdl.microsoft.com/download/symbols", FALSE);

        printf("[*] Loading ci.dll into Symbol Engine...\n");
        DWORD64 ciModuleBase = SymLoadModuleExW(ctx.process, nullptr, L"C:\\Windows\\System32\\ci.dll", nullptr, 0, 0, nullptr, 0);

        if (ciModuleBase) {
            if (auto sym = GetSymbolInfo(ctx, "g_CiOptions")) {
                UINT64 ciLiveBase = getkrnlbase("ci.dll");
                if (ciLiveBase) {
                    offsets.g_CiOptions = ciLiveBase + sym->rva;
                    printf("[+] g_CiOptions Live Address: 0x%llX\n", offsets.g_CiOptions);
                }
                else {
                    printf("[-] Failed to find live base address of ci.dll in memory.\n");
                }
            }
            else {
                printf("[-] Failed to find g_CiOptions symbol in PDB.\n");
            }
            SymUnloadModule64(ctx.process, ciModuleBase);
        }
        else {
            printf("[-] failed to load ci.dll into symbol engine.\n");
        }

        SymCleanup(ctx.process);
        return true;
    }

    if (offsets.NTOSKRNLbase) {
        printf("Main offsets already initialized.\n");
        return true;
    }

    printf("[*] Initializing Dynamic Offset Engine...\n");

    ntstructs::NtoskrnlStructWalker w;
    w.Initialize();

    SymbolContext ctx{};
    InitializeSymbols(kDefaultNtosPath, GetSymbolPath(), ctx);

    auto ResolveField = [&](const char* structName, const char* fieldName, ULONG64& target) -> bool {
        auto field = w.GetField(structName, fieldName);
        if (field) { target = field->offset; return true; }
        return false;
        };

    RESOLVE_FIELD("_EPROCESS", "ActiveProcessLinks", EP_ActiveProcessLinks);
    RESOLVE_FIELD("_EPROCESS", "UniqueProcessId", EP_UniqueProcessId);
    RESOLVE_FIELD("_EPROCESS", "ThreadListHead", EP_ThreadListHead);
    RESOLVE_FIELD("_EPROCESS", "Token", EP_Token);
    RESOLVE_FIELD("_ETHREAD", "ThreadListEntry", ET_ThreadListEntry);
    RESOLVE_FIELD("_ETHREAD", "Cid", ET_Cid);
    RESOLVE_FIELD("_KTHREAD", "StackBase", KT_StackBase);
    RESOLVE_FIELD("_EPROCESS", "Protection", EP_PS_PROTECTION);
    RESOLVE_FIELD("_EPROCESS", "SignatureLevel", EP_SignatureLevel);
    RESOLVE_FIELD("_KTHREAD", "SuspendCount", KT_SuspendCount);
    RESOLVE_FIELD("_KTHREAD", "TrapFrame", KT_TrapFrame);
    RESOLVE_FIELD("_OBJECT_TYPE", "CallbackList", ObjectTypeCallbackList);

    RESOLVE_SYM("KiApcInterrupt", KiApcInterruptBase);
    RESOLVE_SYM("PsInitialSystemProcess", PsInitialSystemProcess);
    RESOLVE_SYM("PsSuspendProcess", PsSuspendProcess);
    RESOLVE_SYM("KeServiceDescriptorTable", KeServiceDescriptorTable);
    RESOLVE_SYM("PsSetCreateProcessNotifyRoutine", PsSetCreateProcessNotifyRoutine);
    RESOLVE_SYM("PsResumeProcess", PsResumeProcess);
    RESOLVE_SYM("ZwTerminateThread", ZwTerminateThreadOffset);
    RESOLVE_SYM("ZwOpenFile", ZwOpenFile);
    RESOLVE_SYM("MiGetPteAddress", MiGetPteAddress);
    RESOLVE_SYM("PsLoadedModuleList", PsLoadedModuleList);
    RESOLVE_SYM("PspCreateProcessNotifyRoutine", PspCreateProcessNotifyRoutine);
    RESOLVE_SYM("PspCreateThreadNotifyRoutine", PspCreateThreadNotifyRoutine);
    RESOLVE_SYM("PspLoadImageNotifyRoutine", PspLoadImageNotifyRoutine);
    RESOLVE_SYM("KeBugCheckCallbackListHead", KeBugCheckCallbackListHead);
    RESOLVE_SYM("IopNotifyShutdownQueueHead", IopNotifyShutdownQueueHead);
    RESOLVE_SYM("EtwTiLogReadWriteVm", EtwTiLogReadWriteVm);
    RESOLVE_SYM("PsProcessType", PsProcessType);

    // syscall offsets
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll) { // stupid stinking warning idc
        FARPROC stub = GetProcAddress(ntdll, "NtSetQuotaInformationFile");
        if (stub) {
            uint32_t sysno = *(uint32_t*)((uint8_t*)stub + 4);
            offsets.Syscall_NtSetQuotaInformationFile = sysno;
            printf("[+] NtSetQuotaInformationFile Syscall Index: 0x%x\n", sysno);
        }  
    }

    // kernlbase 
    UINT64 ntso = getkrnlbase("ntoskrnl.exe");
    offsets.NTOSKRNLbase = ntso;
    printf("[+] ntoskrnl base at: 0x%llx\n", ntso);

    if (ctx.process != 0 && ctx.process != INVALID_HANDLE_VALUE) {
        SymCleanup(ctx.process);
    }

    printf("\n[:0]= Everything dynamic and good !!! \n");   

    return true;
}