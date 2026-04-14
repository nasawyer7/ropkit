#pragma once
#include "global.h"
UINT64 tidfinder(VulnerableDriver& driver, DWORD tid);
UINT64 stackbasefinder(VulnerableDriver& driver, UINT64 ethread);
UINT64 targetretaddress(VulnerableDriver& driver, UINT64 stackbase, UINT64 ntobase);