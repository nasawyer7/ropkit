# ropkit
#### Given a virtual r/w primitive, this is able to execute data kernel attacks kernel code execution 

You bring the r/w primitive from a vulnerable driver, I provide an easy framework for turning that into useful red teaming functions on an device with HVCI. 

It is fully dynamic! Should work on all versions of windows, although I develop on Win11 Pro 25H2. It will essentially be a rootkit based on rop chaining and other data attacks, and it works with HVCI and VBS enabled. I include four different methods of code execution in a hardened environment. [[Information Here](#code-execution-methods)]

This only requires a virtual r/w prim! No need to search for a physical r/w prim like the dell bios driver. 

# Restrictions:

This can run as medium integrity if your driver exploit can leak the EPROCESS structure. If this is not doable, then this must run as high integrity so SEDEBUG privilege can be enabled. If you need this to run as medium integrity and you cannot leak this structure, find your own memory leak. 

This takes kernel memory r/w prim and will use useful attacker functions. This is not for a physical memory r/w prim as you would find in a DMA (direct memory access) device, instead this is for virtual prims from different driver vulns. 

Please create an issue! Would not reccomend using without having a kernel debugger available. 

# Kernel Code Execution features 

* dummy: Creates a small rop chain that simply returns thread after it finishes. Can edit this as much as possible.
blocked by shadow stack (if enabled!) 
* freeze pid: ssdt hijack and issues a syscall to psuspendprocess.
blocked by HLAT and intel VT-rp(if enabled! most likely not) 
* unfreeze pid: same but psresumeprocess.
blocked by HLAT (if enabled! most likely not)
* cop/jop chain -> requires 3d party driver (wip)
* kernel callback -> requires 3d party driver (wip).
blocked by HLAT


# Data only features

* hide pid: hides a process by removing it from the Eprocess linked list. Hides it from most usermode checks. 
* unhide address: if you hide a process, and then stop it, the computer will blue screen. Use this to unhide a process. 
* upgrade pid: gives the process the system token. 
* upaddr address: If you hid your process, you can't call it by pid anymore. This way you can hide a process, then upgrade it to system.
* ppl pid: removes ppl protection given the pid. 
* read address: reads a kernel address
* write address data: writes data to a kernel address.


WIP. 

Yet to implement:
* callback hijacking
* cop/jop chain


This can remove PPL, but does not bypass Control Flow Guard. That requires physical memory r/w, not just a kernel r/w. 
Use https://github.com/bytewreck/DumpGuard to dump current passwords or  https://github.com/ErenCanOzmn/CredentialGuardBypass, or remove PPL on lsass and inject into it directly. 


# BYOVD and Initial setup
Bring your own vulnerable driver with a r/w primitive! Provide a library with these functions: 
```
	void EnablePrimitives();
	void CleanUp();

	void Read(UINT64* iDestinationAddr, UINT64 iTargetAddr, UINT64 iSize);
	void Write(UINT64 iDestinationAddr, UINT64 data);
  void getEPROCESS(); //if you cannot find this structure, make it = 0. 
```
More information is found in the folder labeled useful.

For testing this, review the VulnerableDriverReadWrite.h and VulnerableDriverReadWrite.cpp. Replace the contents with your own exploit. 

The current version uses the unsigned Vulnerable Driver used in .sys. If you simply want to set this up and run this project as is, start that driver with sc.exe and compile this framework. 

To successfully use the dynamic offsets, you need some dll's included in useful. These are windows sdk dll's, you can provide new copies as well. 

# Code execution methods

There are four main methods of executing code in the kernel on windows that I am aware of. I implement two of them. Here is a quick overview of their downsides:

| Method          | Blocked by       | Requires                                       |
| --------------- | ---------------- | ---------------------------------------------- |
| Rop chain       | Shadow stacks    | N/A                                            |
| Callback hijack | HLAT/Intel VT-RP | Driver without CFG |
| COP/JOP chain   | N/A              | Driver without CFG                             |
| SSDT hijack     | HLAT/Intel VT-RP | N/A                      |

1. Rop chain. Fully supported. 
This is blocked by kernel shadow stack, but this is still not enabled by default on most computers. Only works on intel 12gen +.
2. worawit callback. -> not a priority to implement right now, HLAT blocks this - but is not on most computers. I plan to use a remap attack for this to work.
Not really going to implement this. I might eventually, not really a large priority. Intel vt-rp (default on intel 12 gen+) blocks this. no block on amd systems. 
3. COP/JOP -> struggling with finding a way to start the chain. Also requires a 3d party driver or one without CFG. But really one of the best options. nothing will block this if I can set it up good. 
Might eventually implement this. not sure how to overwrite the first return address with shadow stacks. This should bypass shadow stacks if it does work. keeping this as a backup solution when more stuff fails in the future when its blocked. 
4. SSDT hijack. -> fully supported! 
Not much information at all about this attack. I will implememnt this once I get a good cop or jop chain. Will work for a while most likely. When KDP blocks it, we can use Remaping attack (on amd devices) or non HLAT (intel vt-rp) enabled devices. - this is in theory, I havent tested this yet. Working on this rn. - edit it works :D


# most useful resources:
This was made by combining other people's research together into an easy to use project. 

Remapping method: https://tandasat.github.io/blog/2023/07/05/intel-vt-rp-part-1.html

SSDT hijack method: ttps://www.exploitpack.com/blogs/news/bypassing-kernel-code-execution-a-data-only-ssdt-hijack-under-hvci-but-how

Vergilius project for initial offsets: https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_MI_VISIBLE_STATE

Connor mgcar rop kit setup: https://connormcgarr.github.io/hvci/


kernel callback method: https://github.com/worawit/malk

kernel callback explination: https://datafarm-cybersecurity.medium.com/code-execution-against-windows-hvci-f617570e9df0

This was built using my friend's https://github.com/Kalagious/VulnerableDriver and https://github.com/Kalagious/VulnerableDriverReadWrite library. 

To use, provide a library with two different functions: A kernel read, and a kernel write. If you would like to launch this from a medium integrity process, then include a way to leak the address of kernel memory and find EPROCESS struct.  

Thank you so much to Connar Mcgar, and Juan Sacco from Exploit Pack for making this possible. 

I heavily use https://github.com/jsacco/NTKernelWalkerLib/tree/main. This got taken down on github, but there is a copy of the executable version here. https://github.com/mangazoot/ntoskrnlwalker. MAGNAZOOT IS A VIRUS DO NOT BUILD!!! but steal the code, its great, and Juan will unfortunately not post any of his programs online again, so this is one of the only backups. 
