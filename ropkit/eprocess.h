#pragma once
#include "global.h"
UINT64 getprocessbypid(VulnerableDriver& driver, UINT64 pid);
void hideprocessbypid(VulnerableDriver& driver, UINT64 pid);
void tokenupgrader(VulnerableDriver& driver, UINT64 pid);
void tokenupgradebyaddr(VulnerableDriver& driver, UINT64 addr);
void unhidebyaddr(VulnerableDriver& driver, UINT64 addr);
UINT64 getntoskrnlbase(VulnerableDriver& driver);
