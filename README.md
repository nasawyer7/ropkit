# ropkit

Presented at Defcon 34 at Malware Village!
More links here: https://nathan2.com/posts/ropkit

#### Given a virtual r/w primitive, this is able to execute data kernel attacks kernel code execution 

You bring the r/w primitive from a vulnerable driver, I provide an easy framework for turning that into useful red teaming functions on an device with HVCI. 

It is fully dynamic! Should work on all versions of windows, although I develop on Win11 Pro 25H2. It will essentially be a rootkit based on rop chaining and other data attacks, and it works with HVCI and VBS enabled. I include four different methods of code execution in a hardened environment. [[Information Here](#code-execution-methods)]

This only requires a virtual r/w prim! No need to search for a physical r/w prim like the dell bios driver. 

# Restrictions:

This can run as medium integrity if your driver exploit can leak the EPROCESS structure. If this is not doable, then this must run as high integrity so SEDEBUG privilege can be enabled. If you need this to run as medium integrity and you cannot leak this structure, find your own memory leak. 

This takes kernel memory r/w prim and will use useful attacker functions. This is not for a physical memory r/w prim as you would find in a DMA (direct memory access) device, instead this is for virtual prims from different driver vulns. 

Please create an issue! This should not blue screen your computer and there are safety checks. 

Run in interactive mode without any cli arguments, or use cli arguments. 

# Kernel Code Execution features 

* dummy: Creates a small rop chain that simply returns after it finishes. Edit away!
* freeze pid: ssdt hijack and issues a syscall to psuspendprocess.
* unfreeze pid: same but psresumeprocess.
* jop pid: jop chain to freeze a pid. It launches the program again with the argumentsd exename bot pid. This process will freeze.
* frame: useful for data exfil / callbacks. Launches ZwOpenFile by editing stack frames. Blocked by Shadow stacks. 

# Data only features

* hide pid: hides a process by removing it from the Eprocess linked list. Hides it from most usermode checks. 
* unhide address: if you hide a process, and then stop it, the computer will blue screen. Use this to unhide a process. 
* upgrade pid: gives the process the system token. 
* upaddr address: If you hid your process, you can't call it by pid anymore. This way you can hide a process, then upgrade it to system.
* ppl pid: removes ppl protection given the pid. 
* read address: reads a kernel address
* write address data: writes data to a kernel address.
* key: data only but similar to code execution in result, so I put it in the above section.
* callback : removes callbacks from edr's.


# Code execution methods

There are four main methods of executing code in the kernel on windows that I am aware of. I implement all of them. Here is a quick overview of their downsides:

| Method          | Blocked by       | Requires                                       |
| --------------- | ---------------- | ---------------------------------------------- |
| Rop chain       | Shadow Stacks    | N/A                                            |
| Callback hijack | N/A with DKOM, otherwise HLAT/Intel VT-RP | N/A in my implementation, otherwise Driver without CFG | 
| COP/JOP chain   | N/A              | Driver without CFG                             |
| SSDT hijack     | HLAT/Intel VT-RP | N/A                      |
| Trap Frame Edit | Shadow Stacks | N/A |


This can remove PPL, but does not bypass Credential Guard. That requires physical memory r/w, not just a kernel r/w. 
Use https://github.com/bytewreck/DumpGuard to dump current passwords or  https://github.com/ErenCanOzmn/CredentialGuardBypass, or remove PPL on lsass and inject into it directly. 

I implement each of these in unique ways, because previous implementations now fail. Except for the ROP chain. Below are  the articles explaining how the implementation works. 

1. Rop chain implementation: 95% the exact same as https://connormcgarr.github.io/hvci/. Same code too.
2. Callback hijack: I don't really do any callback hijacking as much as simply reading buffers holding keystrokes. Works for legacy style keyboards that proxmox uses. A user can also remove the callbacks on EDR's. 
3. JOP chain: New method using old ideas. https://nathan2.com/posts/jop/
4. SSDT hijack: Uses a remap attack on ssdt to bypass kdp. https://nathan2.com/posts/remap/
5. Trap frame hijack. Novel method that begins a chain. https://nathan2.com/posts/trap/
- I use this to call ZwOpenFile on a network share. This allows data exfil over UDP in the A NAME record, or can beacon out to an external address as a heartbeat. 
- I do not have a computer with shadow stacks to test this. I beleive that the payload would still be sent, however the computer would likely bluescreen after. 


# BYOVD and Initial setup
Bring your own vulnerable driver with a r/w primitive! Provide a library with these functions: 
```
	void EnablePrimitives();
	void CleanUp();

	void Read(UINT64* iDestinationAddr, UINT64 iTargetAddr, UINT64 iSize);
	void Write(UINT64 iDestinationAddr, UINT64 data);
  UINT64 getEPROCESS(); //if you cannot find this structure, make it = 0. 
```
For testing this, review the VulnerableDriverReadWrite.h and VulnerableDriverReadWrite.cpp. Replace the contents with your own exploit. 

This project makes it extremely easy to setup other methods of code execution. Review the readme under the folder labeled useful to understand how to add features. 

The current version uses the unsigned Vulnerable Driver used in .sys. If you simply want to set this up and run this project as is, start that driver with sc.exe and compile this framework. 

The VulnerableDriver.sys includes a function to leak eprocess, which occurs in some exploits. A second driver titled patched is located in the releases as well, and this removes a memory issue with the driver that stops blue screens. It also removes the eprocess leak, and must be run as admin as a result. 

To successfully use the online dynamic offsets, you need some dll's included in the release. These are windows sdk dll's, you can provide new copies as well. 

# Callbacks and Jop chain

My jop chain requires both an nvidia driver and an old procmon driver to function. The drivers are incldued in the release folder. 

I also remove callbacks from edrs, but that is a EDR blinding technique. 

# Offset Resolution

This kit supports offset resolution in three seperate ways. 
1. Online resolution using the dlls dbghelp.dll and symsrv.dll (included in release). Also reaches out to microsoft servers to download PDBs. This logic is based off of these two projects: https://github.com/nasawyer7/NTKernelWalkerLib. Logic is included in NtoskrnlStructs.cpp and SymbolResolver.cpp. 
- This is by far the best method of offset resolution, however it is also the "loudest". Which is why I have included an offline version. 
2. Offline resolution using many different types of pattern scanning techniques. Logic in offlineresolver.cpp.
- This will likely break at some point in time! Currently, everything is completly functional as of 05/10/2026. However, there are many offsets that are likely to change.
- There is also a function called test which compares the current offsets to the offline offset values. If you would like to use the offline version, run the test function to verify that it works. 
3. Gadget resolution based on https://github.com/nasawyer7/ntoskrnlwalker. This is all offline scanning using jsaccos engine. Used for the rop chain, scanning done in GadgetEngine.h.

Want to be completly silent when you run this? Just hardcode the offsets instead. Then, your project will break every month in ntoskrnl, and the eprocess structs will break every 6 months or so. 

# most useful resources:
This was made by combining other people's research together into an easy to use project. 

Remapping method: https://tandasat.github.io/blog/2023/07/05/intel-vt-rp-part-1.html

SSDT hijack method: ttps://www.exploitpack.com/blogs/news/bypassing-kernel-code-execution-a-data-only-ssdt-hijack-under-hvci-but-how

Vergilius project for initial offsets: https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_MI_VISIBLE_STATE

Connor mgcar rop kit setup: https://connormcgarr.github.io/hvci/

jop ideas: https://www.offsec.com/blog/bypassing-intel-cet-with-counterfeit-objects/ 

kernel callback method: https://github.com/worawit/malk

kernel callback explination: https://datafarm-cybersecurity.medium.com/code-execution-against-windows-hvci-f617570e9df0

Basic callback explinations: https://medium.com/@VL1729_JustAT3ch/removing-process-creation-kernel-callbacks-c5636f5c849f

This was built using my friend's https://github.com/Kalagious/VulnerableDriver and https://github.com/Kalagious/VulnerableDriverReadWrite library. 

Thank you so much to Connar Mcgar, and Juan Sacco from Exploit Pack for making this possible. 

I heavily use https://github.com/jsacco/NTKernelWalkerLib/tree/main. This got taken down on github, but there is a copy of the executable version here. https://github.com/mangazoot/ntoskrnlwalker. MAGNAZOOT IS A VIRUS DO NOT BUILD!!! but steal the code, its great, and Juan will unfortunately not post any of his programs online again, so this is one of the only backups. 
