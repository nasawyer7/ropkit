#include <windows.h>

static DWORD WINAPI randomFunction(LPVOID lpParam) {
	return 0;
}

//Conner mg car create dummy thread code
 HANDLE createdummyThread(void)
{

	HANDLE dummyThread = CreateThread(
		NULL,
		0,
		(LPTHREAD_START_ROUTINE)randomFunction,
		NULL,
		CREATE_SUSPENDED,
		NULL
	);

	if (dummyThread == (HANDLE)-1)
	{
		goto exit;
	}
	else
	{
		return dummyThread;
	}
exit:
	return (HANDLE)-1;
}