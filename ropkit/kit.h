#pragma once
#include "global.h"
//leetcoded a bit so its time for oob
class VulnerableDriver; 
class Kit {
public:
	kerneloffsets offsets;
	VulnerableDriver* driver;
	bool InitBase() {
		return initoffset(*driver, offsets, 44); //44 is a magic number, i know bad, it does nothing tho
	}
	bool InitRop() {
		return initoffset(*driver, offsets, 1); // 1 for init rop
	}
	bool InitDSE() {
		return initoffset(*driver, offsets, 0); //0 for init dse
	}
};
extern  Kit* ExploitKit;