/**
 * @file    LinuxKernelDebug.hpp
 * @brief   Host-testable model of a Linux kernel debug session.
 *
 * Mirrors the firmware path: parse the linux_banner, recover a KASLR
 * slide from a known symbol, and walk the task_struct list through
 * tasks.next. A cycle stops the walk.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 */
#pragma once
#include <kstd/kstd.hpp>

namespace hp::lx {

struct Banner {
  bool found = false;
  kstd::u32 major = 0;
  kstd::u32 minor = 0;
  kstd::u32 patch = 0;
};

/**
 * @brief Parse "Linux version X.Y.Z". Returns found=false on a short or
 *        non-matching buffer. Stops at the first non-digit in each part.
 */
constexpr Banner parse_banner(const char *text) noexcept
{
  Banner b;
  if (text == nullptr) return b;
  const char *prefix = "Linux version ";
  kstd::usize i = 0;
  for (; prefix[i] != '\0'; ++i) {
    if (text[i] != prefix[i]) return b;
  }
  auto number = [&](kstd::u32 &out) -> bool {
    if (text[i] < '0' || text[i] > '9') return false;
    kstd::u32 n = 0;
    while (text[i] >= '0' && text[i] <= '9') {
      n = n * 10u + static_cast<kstd::u32>(text[i] - '0');
      ++i;
    }
    out = n;
    return true;
  };
  if (!number(b.major)) return b;
  if (text[i++] != '.') return b;
  if (!number(b.minor)) return b;
  if (text[i++] != '.') return b;
  if (!number(b.patch)) return b;
  b.found = true;
  return b;
}

/**
 * @brief KASLR slide: runtime address of a symbol minus its link address.
 *        A runtime address below the link address is rejected.
 */
constexpr bool kaslr_slide(kstd::u64 runtime, kstd::u64 link, kstd::u64 &slide) noexcept
{
  if (runtime < link) return false;
  slide = runtime - link;
  return true;
}

struct Task {
  kstd::u64 address = 0;
  kstd::u32 pid = 0;
  kstd::u64 next = 0;
  char comm[16] = {};
};

constexpr kstd::usize kTaskCap = 8;

class TaskList {
public:
  constexpr bool add(kstd::u64 address, kstd::u32 pid, const char *comm) noexcept
  {
    if (count_ >= kTaskCap || comm == nullptr) return false;
    Task &t = tasks_[count_++];
    t.address = address;
    t.pid = pid;
    kstd::usize i = 0;
    for (; comm[i] != '\0' && i + 1 < sizeof(t.comm); ++i) t.comm[i] = comm[i];
    t.comm[i] = '\0';
    return true;
  }

  constexpr void link_in_order() noexcept
  {
    for (kstd::usize i = 0; i < count_; ++i) {
      tasks_[i].next = tasks_[(i + 1) % count_].address;
    }
  }

  constexpr kstd::usize count() const noexcept { return count_; }
  const Task &at(kstd::usize i) const noexcept
  {
    static const Task kEmpty{};
    if (i >= count_) return kEmpty;
    return tasks_[i];
  }

  /**
   * @brief Walk from @p start following next. A repeated address ends the
   *        walk so a cycle cannot spin.
   */
  constexpr kstd::usize walk(kstd::u64 start, kstd::usize cap) const noexcept
  {
    kstd::usize n = 0;
    kstd::u64 seen[kTaskCap]{};
    kstd::u64 cur = start;
    while (n < cap && n < kTaskCap) {
      for (kstd::usize i = 0; i < n; ++i) {
        if (seen[i] == cur) return n;
      }
      const Task *t = find(cur);
      if (t == nullptr) return n;
      seen[n++] = cur;
      cur = t->next;
      if (cur == 0 || cur == start) return n;
    }
    return n;
  }

private:
  constexpr const Task *find(kstd::u64 address) const noexcept
  {
    for (kstd::usize i = 0; i < count_; ++i) {
      if (tasks_[i].address == address) return &tasks_[i];
    }
    return nullptr;
  }

  Task tasks_[kTaskCap]{};
  kstd::usize count_ = 0;
};

} // namespace hp::lx
