#pragma once
#include "global.h"
UINT64 getpteaddr(UINT64 virtualAddress, UINT64 pteBase);
UINT64 getbase(VulnerableDriver& driver, const kerneloffsets& offsets);
void remap(VulnerableDriver& driver, const kerneloffsets& offsets);