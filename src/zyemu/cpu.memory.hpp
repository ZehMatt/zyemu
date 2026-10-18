#pragma once

#include "internal.hpp"

#include <cstdint>
#include <zyemu/types.hpp>

namespace zyemu::memory
{
    StatusCode ZYEMU_FASTCALL read(detail::ThreadContext* ctx, std::uint64_t address, void* buffer, std::size_t length);

    StatusCode ZYEMU_FASTCALL write(detail::ThreadContext* ctx, std::uint64_t address, const void* buffer, std::size_t length);

    StatusCode readMemory(
        detail::CPUState* state, ThreadId tid, std::uint64_t address, void* buffer, std::size_t length,
        MemoryProtection required);

    StatusCode writeMemory(
        detail::CPUState* state, ThreadId tid, std::uint64_t address, const void* buffer, std::size_t length,
        MemoryProtection required);

    StatusCode map(detail::CPUState* state, std::uint64_t address, std::size_t size, MemoryProtection protection);

    StatusCode protect(detail::CPUState* state, std::uint64_t address, std::size_t size, MemoryProtection protection);

    StatusCode unmap(detail::CPUState* state, std::uint64_t address, std::size_t size);

    void destroy(detail::CPUState* state);

} // namespace zyemu::memory
