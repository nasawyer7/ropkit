#pragma once
#include <windows.h>
#include <iostream>
#include <optional>
#include <thread>
#include <process.h>
#include <psapi.h>
#include <fltuser.h> 
#include <stdio.h>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "FltLib.lib")
class VulnerableDriver;
#include "VulnerableDriverReadWrite.h"

#include "ntdll.h"
#include "offsets.h"
#include "NtoskrnlStructs.hpp"
#include "callbacks.h"
#include "keys.h"
#include "dsedisable.h"
#include "kit.h"