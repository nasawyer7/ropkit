#include <iostream>
#include <string>
#include "vulndriver.h"

int main(int argc, char** argv) {

    VulnerableDriver driver;
    if (!driver.EnablePrimitives()) {
        printf("driver failed. fix it lol\n");
        return 1;
    }

    uint64_t addr = std::stoull(argv[1], nullptr, 16);
    std::string mode = argv[2];

    if (mode == "read") {
        uint8_t buf[64] = { 0 };
        if (driver.Read(buf, addr, sizeof(buf))) {
            for (int i = 0; i < 64; i++) {
                printf("%02X ", buf[i]);
                if ((i + 1) % 16 == 0) printf("\n");
            }
        }
    }
    else if (mode == "write" && argc == 4) {
        uint64_t val = std::stoull(argv[3], nullptr, 16);
        driver.Write(addr, &val, sizeof(val));
        printf("[+] Wrote %llx to %llx\n", val, addr);
    }else {
        printf("Call like so: ropkit address read. or ropkit address write value.\n");
    }

    driver.CleanUp();
    return 0;
}