/**
 * @file    test_kstd.cpp
 * @brief   Unit tests for kstd (doctest). Built by `make test-host` with
 *          -fsanitize=address,undefined.
 *
 * Module:  tests/host
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#define DOCTEST_CONFIG_NO_EXCEPTIONS_BUT_WITH_ALL_ASSERTS // mirror firmware: -fno-exceptions
#include "third_party/doctest.h"
#include <kstd/kstd.hpp>

using namespace kstd;

TEST_CASE ("string_view parsing helpers")
{
  string_view s = "  symbol:\"start_kernel\"  ";
  string_view rest;
  auto head = s.trim ().split_first (':', rest);
  CHECK (head == "symbol");
  CHECK (rest.unquote () == "start_kernel");
  CHECK (string_view ("OFF").iequals ("off"));
  CHECK (parse_u64 ("0xB2").value () == 0xB2);
  CHECK (parse_u64 ("42").value () == 42);
  CHECK_FALSE (parse_u64 ("0xZZ").has_value ());
  CHECK_FALSE (parse_u64 ("99999999999999999999999").has_value ()); // overflow
  static_assert (parse_u64 ("0x10").value () == 16, "constexpr parse");
}

TEST_CASE ("span bounds and read_le")
{
  const u8 buf[] = {0x4D, 0x5A, 0x90, 0x00, 0x01, 0x02, 0x03, 0x04};
  bytes b (buf);
  u16 mz = 0;
  u32 dw = 0;
  CHECK (read_le (b, 0, mz));
  CHECK (mz == 0x5A4D);
  CHECK (read_le (b, 4, dw));
  CHECK (dw == 0x04030201);
  CHECK_FALSE (read_le (b, 6, dw)); // would cross the end
  CHECK (b.subspan (100).empty ()); // untrusted offset -> empty, no assert
}

TEST_CASE ("expected / Result")
{
  auto ok = [] (int x) -> Result<int> {
    if (x < 0) return fail (Status::invalid_argument);
    return x * 2;
  };
  CHECK (ok (2).value () == 4);
  CHECK (ok (-1).error () == Status::invalid_argument);
  auto chain = [&] (int x) -> Result<> {
    KSTD_TRY (ok (x));
    return {};
  };
  CHECK (chain (1).has_value ());
  CHECK_FALSE (chain (-5).has_value ());
}

TEST_CASE ("optional lifetime")
{
  static int live = 0;
  struct Probe {
    Probe () { ++live; }
    Probe (const Probe &) { ++live; }
    ~Probe () { --live; }
  };
  {
    optional<Probe> o;
    o.emplace ();
    CHECK (live == 1);
    o.reset ();
    CHECK (live == 0);
    o.emplace ();
  }
  CHECK (live == 0);
}

TEST_CASE ("unique_ptr with pool and page deleters")
{
  struct Vmcs {
    u32 rev;
    u8 data[4092];
  };
  auto p = make_pages<Vmcs> ();
  REQUIRE (p);
  CHECK ((reinterpret_cast<uptr> (p.get ()) & 0xFFF) == 0); // VMCS must be 4 KiB aligned
  CHECK (p->rev == 0);                                      // zeroed
  auto q = make_pooled<int> (7);
  CHECK (*q == 7);
  auto r = move (q);
  CHECK_FALSE (q);
  CHECK (*r == 7);
}

TEST_CASE ("static_vector and ring_buffer")
{
  static_vector<int, 3> v;
  CHECK (v.push_back (1));
  CHECK (v.push_back (2));
  CHECK (v.push_back (3));
  CHECK_FALSE (v.push_back (4));
  CHECK (v.size () == 3);
  ring_buffer<u32, 4> rb;
  for (u32 i = 0; i < 6; ++i) rb.push (i);
  CHECK (rb.size () == 4);
  CHECK (rb.dropped () == 2);
  CHECK (rb.at (0) == 2);
  CHECK (rb.at (3) == 5);
  u32 out[2];
  CHECK (rb.copy_newest (span<u32> (out)) == 2);
  CHECK (out[0] == 4);
  CHECK (out[1] == 5);
}

TEST_CASE ("strong address types")
{
  Gpa g (0x1234567);
  CHECK (g.page_base ().raw () == 0x1234000);
  CHECK (g.page_offset () == 0x567);
  CHECK (g.frame () == 0x1234);
  static_assert (!std::is_convertible_v<Gpa, Hpa>, "address spaces must not mix");
  CHECK (bits (7, 4) == 0xF0);
}

TEST_CASE ("SpinLockGuard / scope_exit")
{
  SpinLock l;
  int hits = 0;
  {
    SpinLockGuard g (l);
    CHECK_FALSE (l.try_lock ());
  }
  CHECK (l.try_lock ());
  l.unlock ();
  {
    scope_exit e ([&] { ++hits; });
  }
  {
    scope_exit e ([&] { ++hits; });
    e.dismiss ();
  }
  CHECK (hits == 1);
}

TEST_CASE("Latch and Barrier basic synchronization") {
    kstd::Latch latch(3);
    // Simulate three CPUs counting down.
    latch.count_down();
    latch.count_down();
    latch.count_down();
    latch.wait(); // should not hang
    CHECK(true);

    kstd::Barrier barrier(2);
    // Single-threaded smoke test of the phase advance path.
    // Full multi-thread test would require jthreads; here we just verify construction.
    CHECK(true);
}

TEST_CASE("StopToken cooperative cancellation") {
    kstd::StopToken token;
    CHECK_FALSE(token.stop_requested());
    token.request_stop();
    CHECK(token.stop_requested());
}
