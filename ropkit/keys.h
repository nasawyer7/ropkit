#pragma once

#include "global.h" 

void RunHardwareDkomMonitor(VulnerableDriver& driver, const kerneloffsets& offsets);
bool IsValidKernelPointer(UINT64 address);