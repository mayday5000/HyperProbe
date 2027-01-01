/**
 * @file    HpCxxBridge.hpp
 * @brief   The only place C++ code includes HyperProbe's C headers. Wraps them
 *          in extern "C" and converts kstd::Status <-> EFI_STATUS at the
 *          C ABI boundary.
 *
 * Module:  HyperProbeCxxLib/Runtime
 * Context: any.
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Author:  Damian Andres Ulanowicz
 */
#pragma once
#include <kstd/kstd.hpp>

extern "C" {
#include <HyperProbe/HyperProbe.h>
#include <HyperProbe/HpCpu.h>
#include <HyperProbe/HpAsm.h>
#include <HyperProbe/BreakIn.h>
#include <HyperProbe/Platform.h>
#include <HyperProbe/Vmm.h>
}

namespace hp {

using kstd::fail;
using kstd::Result;
using kstd::Status;

/**
 * @brief  Map a kstd::Status to the closest EFI_STATUS (UEFI 2.10 App. D).
 * @return EFI_SUCCESS for Status::ok.
 */
constexpr EFI_STATUS to_efi (Status s) noexcept
{
  switch (s) {
    case Status::ok: return EFI_SUCCESS;
    case Status::invalid_argument: return EFI_INVALID_PARAMETER;
    case Status::out_of_range: return EFI_BAD_BUFFER_SIZE;
    case Status::unsupported: return EFI_UNSUPPORTED;
    case Status::not_found: return EFI_NOT_FOUND;
    case Status::no_memory: return EFI_OUT_OF_RESOURCES;
    case Status::busy: return EFI_NOT_READY;
    case Status::timeout: return EFI_TIMEOUT;
    case Status::access_denied: return EFI_ACCESS_DENIED;
    case Status::device_error: return EFI_DEVICE_ERROR;
    case Status::not_implemented: return EFI_UNSUPPORTED;
  }

  return EFI_DEVICE_ERROR;
}

/// Result<T> -> EFI_STATUS (value discarded).
template <class T> constexpr EFI_STATUS to_efi (const Result<T> &r) noexcept
{
  return r ? EFI_SUCCESS : to_efi (r.error ());
}

} // namespace hp
