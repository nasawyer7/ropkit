#pragma once
#include "global.h"
UINT64 tidfinder(VulnerableDriver& driver, DWORD tid, const kerneloffsets& offsets);
UINT64 stackbasefinder(VulnerableDriver& driver, UINT64 ethread, const kerneloffsets& offsets);
UINT64 targetretaddress(VulnerableDriver& driver, UINT64 stackbase, UINT64 ntobase, const kerneloffsets& offsets);