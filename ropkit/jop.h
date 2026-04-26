#pragma once
#include "global.h" 

void setupjop(VulnerableDriver& driver, const kerneloffsets& offsets, UINT64 targetEProcess);
UINT64 deviceObjectFromHandle(HANDLE hDevice, VulnerableDriver& driver);
