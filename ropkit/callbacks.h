#pragma once
#include "global.h"
struct DriverInfo {
    UINT64 address;
    char name[MAX_PATH];
    UINT64 size;
    UINT64 callbacklocation;
};
UINT64 removecallback(VulnerableDriver& driver, const kerneloffsets& offsets);