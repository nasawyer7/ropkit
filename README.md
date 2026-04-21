# ropkit
#### Given a r/w primitive, this will be able to execute assembly in a rop chain on the kernel, and do other normal kernel attacks. 

You bring the r/w primitive from a vulnerable driver, I provide an easy framework for turning that into useful red teaming functions on an device with HVCI. 

It is fully dynamic! Should work on all versions of windows, although I develop on Win11 Pro 25H2. 

It will essentially be a rootkit based on rop chaining, and it works with HVCI and VBS enabled. Until the shadowstack is eneabled by default, this will work. And even when the shadow stack is enabled, JOP/COP has not been implemented on windows. 

# Usability:

This can run as medium integrity if your driver exploit can leak the EPROCESS structure. If this is not doable, then this must run as high integrity so SEDEBUG privilege can be enabled. If you need this to run as medium integrity, find your own memory leak. 

This takes kernel memory r/w prim and will use useful attacker functions. This is not for a physical memory r/w prim as you would find in a DMA (direct memory access) device, instead this is for driver vulns. 

Please create an issue! Would not reccomend using without having a kernel debugger available. 

# Features: 
```
dummy: Creates a small rop chain that simply returns thread after it finishes. Can edit this as much as possible. 
hide pid: hides a process by removing it from the Eprocess linked list. Hides it from most usermode checks. 
unhide address: if you hide a process, and then stop it, the computer will blue screen. Use this to unhide a process. 
upgrade pid: gives the process the system token. 
upaddr address: If you hid your process, you can't call it by pid anymore. This way you can hide a process, then upgrade it to system.
ppl pid: removes ppl protection given the pid. 
read address: reads a kernel address
write address data: writes data to a kernel address. 
```

WIP. 

* Yet to implement:
* COP/JOP style chains 
* SSDT hijack
* Useful pre-built chains
* Chaining other binaries together for ROP
* CFG bypass and test
* Better documentation



This can remove PPL, but does not bypass Control Flow Guard. That requires physical memory r/w, not just a kernel r/w. 
Use https://github.com/bytewreck/DumpGuard to dump current passwords or  https://github.com/ErenCanOzmn/CredentialGuardBypass, or remove PPL on lsass and inject into it directly. 


This was built using my friend's https://github.com/Kalagious/VulnerableDriver and https://github.com/Kalagious/VulnerableDriverReadWrite library. 

To use, provide a library with two different functions: A kernel read, and a kernel write. If you would like to launch this from a medium integrity process, then include a way to leak the address of kernel memory and find EPROCESS struct.  

Thank you so much to Connar Mcgar, and Juan Sacco from Exploit Pack for making this possible. 

I heavily use https://github.com/jsacco/NTKernelWalkerLib/tree/main. This got taken down on github, but there is a copy of the executable version here. https://github.com/mangazoot/ntoskrnlwalker. MAGNAZOOT IS A VIRUS DO NOT BUILD!!! but steal the code, its great, and Juan will unfortunately not post any of his programs online again, so this is one of the only backups. 


# BYOVD
Bring your own vulnerable driver with a r/w primitive! Provide a library with these functions: 
