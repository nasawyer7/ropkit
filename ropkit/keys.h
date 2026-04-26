#pragma once

#include "global.h" // This likely already defines SH_TABLE_ENTRY and SH_INFORMATION

// ========================================================================
// EXPORTED PROTOTYPES
// ========================================================================
void RunHardwareDkomMonitor(VulnerableDriver& driver, const kerneloffsets& offsets);