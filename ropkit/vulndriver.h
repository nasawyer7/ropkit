#pragma once
#include <windows.h>
#include <vector>
#include <cstdint>

class VulnerableDriver {
private:
    HANDLE hDevice = INVALID_HANDLE_VALUE;
    const char* devicePath = "\\\\.\\VulnDriver";

public:
    VulnerableDriver() = default;

    bool EnablePrimitives() {
        hDevice = CreateFileA(devicePath, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hDevice == INVALID_HANDLE_VALUE) return false;
        printf("[+] Driver handle obtained: %p\n", hDevice);
        return true;
    }


    bool Read(void* output, uint64_t address, size_t size) {
        if (hDevice == INVALID_HANDLE_VALUE) return false;

        std::vector<uint8_t> buffer(16 + size);
        *reinterpret_cast<uint64_t*>(&buffer[0]) = (uint64_t)size;
        *reinterpret_cast<uint64_t*>(&buffer[8]) = address;

        DWORD bytesRead = 0;
        if (ReadFile(hDevice, buffer.data(), (DWORD)buffer.size(), &bytesRead, nullptr)) {
            memcpy(output, buffer.data(), size);
            return true;
        }
        return false;
    }

    bool Write(uint64_t address, void* data, size_t size) {
        if (hDevice == INVALID_HANDLE_VALUE) return false;
        size_t totalBufferSize = 16 + size;
        std::vector<uint8_t> buffer(totalBufferSize, 0);
        *reinterpret_cast<uint64_t*>(&buffer[0]) = (uint64_t)size;
        *reinterpret_cast<uint64_t*>(&buffer[8]) = address;
        memcpy(&buffer[16], data, size);

        DWORD bytesWritten = 0;
        bool result = WriteFile(hDevice, buffer.data(), (DWORD)buffer.size(), &bytesWritten, nullptr);
        return result;
    }

    void CleanUp() {
        if (hDevice != INVALID_HANDLE_VALUE) {
            CloseHandle(hDevice);
            hDevice = INVALID_HANDLE_VALUE;
            printf("[+] Handle closed.\n");
        }
    }

    ~VulnerableDriver() { CleanUp(); }
};