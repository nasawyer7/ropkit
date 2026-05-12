This folder is not for building but instead has a few useful things in it. 

The dll's in this folder are required for dynamic resolution to work, unless you want to hardcode all of the offsets. Just put them next to the executable once you compile. 

Also, an attached section of just the .txt section of ntsokrnl is in this file. Download it and grep through it for useful gadgets if you would like to make a rop chain with. This was taken on April 13th, 2026 for reference. And the offsets change every patch tuesday. But it should tell you if a gadget is here or not. 


# Editing the Rop chain 

To change how the rop chain works, go to firstrop.cpp and add to the chain. Remember to overwrite the last argument backwards. The gadgets that I already have in the chain make it extremely easy to issue a call using a kernel function. 

If you need extra gadgets, download the .txt file in this folder and grep through it for ideas. 

Always ensure that the first overwrite occurs LAST, or if your on a really slow computer increase the waiting time in the main function (ropkit.cpp) until the thread is suspended. 

You will likely need to find an offset of a new function if you are doing this! In that case, you must add to the structure. 

# Adding offsets

In this framework, I grab offsets, add them to a structure, and then reference that structure. 

Edit your new offset name in offset.h as a UINT64. 
Then go to autooffsets.cpp and use the macro for the offset in the kernel structure or the symbol you need. 
Current example of either, but there are many in those folders. 
```
    RESOLVE_SYM("KiApcInterrupt", KiApcInterruptBase);
    RESOLVE_FIELD("_KTHREAD", "SuspendCount", KT_SuspendCount);
```

# Editing an SSDT hijack 

Review remap.cpp, and add a new function to execute your call. Then edit remap.h to add your new function, and call it from ropkit.cpp. In the below example, I call pssuspendprocess with the argument as the eprocess struccture I want to suspend. 

```
void Kit::FreezeProcess(UINT64 pid) {
    UINT64 target_eprocess = getprocessbypid(driver, pid, offsets);

    // pass eprocess as argument 1 for psresume/suspend. 
    NTSTATUS status = ExecuteKernelFunction(driver, target_eprocess, 0, 0, 0, offsets.PsSuspendProcess, offsets);

    if (status == 0x00000000) {
        printf("[+] succeded in freezing. \n");
    }
    else {
        printf("[-] Failed. ntstatus: 0x%08X\n", status);
    }
}
```

# Running the JOP chain

Simple copy and paste powershell commands to start all of the necessary drivers for the jop chain. 

Download procmon from here: https://process-monitor.en.uptodown.com/windows/download/85462726 

The .sys for the nvidia driver and procmon driver are included in releases. They can be downloaded from there instead as well, and created with sc.exe. 
```
C:\users\CHANGETOURUSER\Downloads\process-monitor-3-92\Procmon64.exe

sc.exe start nvlddmkm
stop-process -name Procmon64
```

# Adding new exploits
This project uses OOP to pass down offsets and the vulnerable driver into all functions. 

Add a new function in kit.h under public like so: `void removeppl(UINT64 pid);`

Then add a new cpp file under the exploits filter, and define the function.

Call it in the main.cpp, adding an if else like so. 
```
        else if (mode == "ppl" && argc == 3) {
            UINT64 pid = stoi(argv[2]);
            ExploitKit->removeppl(pid);
        }
```
