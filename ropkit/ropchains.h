#pragma once
#include "global.h"
void ropreturn(VulnerableDriver& driver, UINT64 ntobase, UINT64 targetret, UINT64 threadhandle, const kerneloffsets& offsets);