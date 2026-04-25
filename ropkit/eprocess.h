#pragma once
#include "global.h"
UINT64 getprocessbypid(VulnerableDriver& driver, UINT64 pid, const kerneloffsets& offsets);
void hideprocessbypid(VulnerableDriver& driver, UINT64 pid, const kerneloffsets& offsets);
void tokenupgrader(VulnerableDriver& driver, UINT64 pid, const kerneloffsets& offsets);
void tokenupgradebyaddr(VulnerableDriver& driver, UINT64 addr, const kerneloffsets& offsets);
void unhidebyaddr(VulnerableDriver& driver, UINT64 addr, const kerneloffsets& offsets);
UINT64 getntoskrnlbase(VulnerableDriver& driver, const kerneloffsets& offsets);
UINT64 admineprocess(VulnerableDriver& driver, const kerneloffsets& offsets);
void removeppl(VulnerableDriver& driver, UINT64 pid, const kerneloffsets& offsets);
void freezer(VulnerableDriver& driver, UINT64 pid, bool freeze, const kerneloffsets& offsets);
void ssdt(VulnerableDriver& driver, UINT64 pid, bool freeze, const kerneloffsets& offsets);
UINT64 getkrnlbase(VulnerableDriver& driver, const kerneloffsets& offsets, const char* targetName);