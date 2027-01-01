/**
 * @file    test_bcd_hivex.cpp
 * @brief   Host-side BCD hive parsing through hivex.
 *
 * hivex reads and writes real registry hives. The firmware records the
 * BCD file as bytes; the host uses hivex to parse and modify it.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "third_party/doctest.h"
#include <hivex.h>
#include <cstdio>
#include <fstream>
#include <vector>
#include <cstdint>

static std::vector<uint8_t> minimal_hive()
{
    std::vector<uint8_t> hive(8192, 0);
    hive[0] = 'r'; hive[1] = 'e'; hive[2] = 'g'; hive[3] = 'f';
    hive[20] = 1; /* major */
    hive[24] = 3; /* minor */
    hive[32] = 32; /* root cell offset */
    hive[40] = 0x00; hive[41] = 0x10; /* bins data size 4096 */
    hive[44] = 1; /* clustering factor */
    uint32_t sum = 0;
    for (size_t i = 0; i < 127; ++i) {
        uint32_t w = hive[i * 4] | (hive[i * 4 + 1] << 8)
                   | (hive[i * 4 + 2] << 16) | (hive[i * 4 + 3] << 24);
        sum ^= w;
    }
    hive[508] = sum & 0xFF;
    hive[509] = (sum >> 8) & 0xFF;
    hive[510] = (sum >> 16) & 0xFF;
    hive[511] = (sum >> 24) & 0xFF;
    hive[4096] = 'h'; hive[4097] = 'b'; hive[4098] = 'i'; hive[4099] = 'n';
    hive[4096 + 8] = 0x00; hive[4096 + 9] = 0x10; /* HBIN size 4096 */
    return hive;
}

TEST_CASE("hivex is linked and rejects a malformed hive") {
    auto hive = minimal_hive();
    const char *path = "/tmp/test_bcd.hiv";
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char *>(hive.data()), hive.size());
    out.close();
    hive_h *h = hivex_open(path, 0);
    /* A hive without valid cells is rejected. A real BCD would open. */
    CHECK(h == nullptr);
    std::remove(path);
}
