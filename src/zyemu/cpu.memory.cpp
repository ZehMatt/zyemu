#include "cpu.memory.hpp"

#include <algorithm>
#include <cstring>
#include <new>

namespace zyemu::memory
{
    using namespace detail;

    static MemoryPage zeroPage{};

    static constexpr std::uint64_t kPageMask = kPageSize - 1;

    static bool isCanonical(std::uint64_t address)
    {
        return static_cast<std::uint64_t>(static_cast<std::int64_t>(address << 16) >> 16) == address;
    }

    static std::size_t getTableIndex(std::uint64_t address, std::size_t level)
    {
        const auto shift = kPageShift + level * kPageTableBits;
        return static_cast<std::size_t>(address >> shift) & (kPageTableEntries - 1);
    }

    static MemoryPage* getEntryPage(const void* entry)
    {
        return reinterpret_cast<MemoryPage*>(reinterpret_cast<std::uintptr_t>(entry) & ~kPageEntryProtectionMask);
    }

    static MemoryProtection getEntryProtection(const void* entry)
    {
        return static_cast<MemoryProtection>(reinterpret_cast<std::uintptr_t>(entry) & kPageEntryProtectionMask);
    }

    static void* makeEntry(MemoryPage* page, MemoryProtection protection)
    {
        const auto bits = static_cast<std::uintptr_t>(protection) & kPageEntryProtectionMask;
        return reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(page) | bits);
    }

    static bool hasProtection(MemoryProtection protection, MemoryProtection required)
    {
        return (protection & required) == required;
    }

    static void releasePage(MemoryPage* page)
    {
        if (page == &zeroPage)
        {
            return;
        }

        if (page->refCount.fetch_sub(1, std::memory_order_acq_rel) == 1)
        {
            delete page;
        }
    }

    static void releaseNode(MemoryNode* node, std::size_t level)
    {
        if (node->refCount.fetch_sub(1, std::memory_order_acq_rel) != 1)
        {
            return;
        }

        for (auto* entry : node->entries)
        {
            if (entry == nullptr)
            {
                continue;
            }

            if (level == 0)
            {
                releasePage(getEntryPage(entry));
            }
            else
            {
                releaseNode(static_cast<MemoryNode*>(entry), level - 1);
            }
        }

        delete node;
    }

    static void retainEntry(void* entry, bool isPage)
    {
        if (isPage)
        {
            auto* page = getEntryPage(entry);
            if (page != &zeroPage)
            {
                page->refCount.fetch_add(1, std::memory_order_relaxed);
            }
        }
        else
        {
            static_cast<MemoryNode*>(entry)->refCount.fetch_add(1, std::memory_order_relaxed);
        }
    }

    static const std::byte* findPage(const AddressSpace& space, std::uint64_t address, MemoryProtection required)
    {
        const void* entry = space.root;
        for (std::size_t level = kPageTableLevels; level-- > 0;)
        {
            if (entry == nullptr)
            {
                return nullptr;
            }
            entry = static_cast<const MemoryNode*>(entry)->entries[getTableIndex(address, level)];
        }

        if (entry == nullptr || !hasProtection(getEntryProtection(entry), required))
        {
            return nullptr;
        }

        return getEntryPage(entry)->data.data();
    }

    static StatusCode makeUniqueNode(void*& slot, std::size_t level)
    {
        auto* node = static_cast<MemoryNode*>(slot);
        if (node->refCount.load(std::memory_order_acquire) == 1)
        {
            return StatusCode::success;
        }

        auto* copy = new (std::nothrow) MemoryNode{};
        if (copy == nullptr)
        {
            return StatusCode::outOfMemory;
        }

        copy->entries = node->entries;
        for (auto* entry : copy->entries)
        {
            if (entry != nullptr)
            {
                retainEntry(entry, level == 0);
            }
        }

        releaseNode(node, level);
        slot = copy;
        return StatusCode::success;
    }

    static StatusCode getPageSlot(AddressSpace& space, std::uint64_t address, bool create, void**& pageSlot)
    {
        void** slot = &space.root;
        for (std::size_t level = kPageTableLevels; level-- > 0;)
        {
            if (*slot == nullptr)
            {
                if (!create)
                {
                    return StatusCode::exceptionPageFault;
                }

                auto* node = new (std::nothrow) MemoryNode{};
                if (node == nullptr)
                {
                    return StatusCode::outOfMemory;
                }
                *slot = node;
            }
            else if (auto status = makeUniqueNode(*slot, level); status != StatusCode::success)
            {
                return status;
            }

            auto* node = static_cast<MemoryNode*>(*slot);
            slot = &node->entries[getTableIndex(address, level)];
        }

        pageSlot = slot;
        return StatusCode::success;
    }

    static StatusCode getWritablePage(AddressSpace& space, std::uint64_t address, std::byte*& data)
    {
        void** slot{};
        if (auto status = getPageSlot(space, address, false, slot); status != StatusCode::success)
        {
            return status;
        }

        if (*slot == nullptr)
        {
            return StatusCode::exceptionPageFault;
        }

        auto* page = getEntryPage(*slot);
        if (page == &zeroPage || page->refCount.load(std::memory_order_acquire) != 1)
        {
            auto* copy = new (std::nothrow) MemoryPage{};
            if (copy == nullptr)
            {
                return StatusCode::outOfMemory;
            }

            if (page != &zeroPage)
            {
                copy->data = page->data;
                releasePage(page);
            }

            *slot = makeEntry(copy, getEntryProtection(*slot));
            page = copy;
        }

        data = page->data.data();
        return StatusCode::success;
    }

    static StatusCode checkRange(
        const AddressSpace& space, std::uint64_t address, std::size_t length, MemoryProtection required)
    {
        const auto lastPage = (address + (length - 1)) & ~kPageMask;
        for (auto page = address & ~kPageMask;; page += kPageSize)
        {
            if (!isCanonical(page))
            {
                return StatusCode::exceptionGeneralProtection;
            }

            if (findPage(space, page, required) == nullptr)
            {
                return StatusCode::exceptionPageFault;
            }

            if (page == lastPage)
            {
                return StatusCode::success;
            }
        }
    }

    static StatusCode readInternal(
        CPUState* state, std::uint64_t address, void* buffer, std::size_t length, MemoryProtection required)
    {
        auto* dst = static_cast<std::byte*>(buffer);
        while (length != 0)
        {
            if (!isCanonical(address))
            {
                return StatusCode::exceptionGeneralProtection;
            }

            const auto offset = static_cast<std::size_t>(address & kPageMask);
            const auto chunk = std::min(length, kPageSize - offset);

            const auto* page = findPage(state->memory, address, required);
            if (page == nullptr)
            {
                return StatusCode::exceptionPageFault;
            }

            std::memcpy(dst, page + offset, chunk);

            dst += chunk;
            address += chunk;
            length -= chunk;
        }

        return StatusCode::success;
    }

    static StatusCode writeInternal(
        CPUState* state, std::uint64_t address, const void* buffer, std::size_t length, MemoryProtection required)
    {
        if (length == 0)
        {
            return StatusCode::success;
        }

        if (auto status = checkRange(state->memory, address, length, required); status != StatusCode::success)
        {
            return status;
        }

        const auto* src = static_cast<const std::byte*>(buffer);
        while (length != 0)
        {
            const auto offset = static_cast<std::size_t>(address & kPageMask);
            const auto chunk = std::min(length, kPageSize - offset);

            std::byte* page{};
            if (auto status = getWritablePage(state->memory, address, page); status != StatusCode::success)
            {
                return status;
            }

            std::memcpy(page + offset, src, chunk);

            src += chunk;
            address += chunk;
            length -= chunk;
        }

        return StatusCode::success;
    }

    StatusCode readMemory(
        CPUState* state, ThreadId tid, std::uint64_t address, void* buffer, std::size_t length, MemoryProtection required)
    {
        if (state->memReadHandler != nullptr)
        {
            const auto accessType = required == MemoryProtection::execute ? MemoryAccessType::instruction
                : required == MemoryProtection::none                      ? MemoryAccessType::direct
                                                                          : MemoryAccessType::data;
            return state->memReadHandler(*state->owner, tid, address, buffer, length, accessType, state->memReadUserData);
        }

        return readInternal(state, address, buffer, length, required);
    }

    StatusCode writeMemory(
        CPUState* state, ThreadId tid, std::uint64_t address, const void* buffer, std::size_t length, MemoryProtection required)
    {
        if (state->memWriteHandler != nullptr)
        {
            const auto accessType = required == MemoryProtection::none ? MemoryAccessType::direct : MemoryAccessType::data;
            return state->memWriteHandler(*state->owner, tid, address, buffer, length, accessType, state->memWriteUserData);
        }

        return writeInternal(state, address, buffer, length, required);
    }

    StatusCode read(ThreadContext* ctx, std::uint64_t address, void* buffer, std::size_t length)
    {
        return readMemory(ctx->cpuState, ctx->tid, address, buffer, length, MemoryProtection::read);
    }

    StatusCode write(ThreadContext* ctx, std::uint64_t address, const void* buffer, std::size_t length)
    {
        return writeMemory(ctx->cpuState, ctx->tid, address, buffer, length, MemoryProtection::write);
    }

    static StatusCode validateRegion(std::uint64_t address, std::size_t size, std::uint64_t& lastPage)
    {
        if (size == 0)
        {
            return StatusCode::invalidSize;
        }

        if (((address | size) & kPageMask) != 0)
        {
            return StatusCode::invalidAlignment;
        }

        const auto last = address + (size - 1);
        if (last < address)
        {
            return StatusCode::invalidSize;
        }

        if (!isCanonical(address) || !isCanonical(last) || ((address ^ last) >> 47) != 0)
        {
            return StatusCode::invalidAddress;
        }

        lastPage = last & ~kPageMask;
        return StatusCode::success;
    }

    StatusCode map(CPUState* state, std::uint64_t address, std::size_t size, MemoryProtection protection)
    {
        std::uint64_t lastPage{};
        if (auto status = validateRegion(address, size, lastPage); status != StatusCode::success)
        {
            return status;
        }

        for (auto page = address;; page += kPageSize)
        {
            void** slot{};
            if (auto status = getPageSlot(state->memory, page, true, slot); status != StatusCode::success)
            {
                return status;
            }

            auto* pageData = *slot == nullptr ? &zeroPage : getEntryPage(*slot);
            *slot = makeEntry(pageData, protection);

            if (page == lastPage)
            {
                return StatusCode::success;
            }
        }
    }

    StatusCode protect(CPUState* state, std::uint64_t address, std::size_t size, MemoryProtection protection)
    {
        std::uint64_t lastPage{};
        if (auto status = validateRegion(address, size, lastPage); status != StatusCode::success)
        {
            return status;
        }

        if (checkRange(state->memory, address, size, MemoryProtection::none) != StatusCode::success)
        {
            return StatusCode::invalidAddress;
        }

        for (auto page = address;; page += kPageSize)
        {
            void** slot{};
            if (auto status = getPageSlot(state->memory, page, false, slot); status != StatusCode::success)
            {
                return status;
            }

            *slot = makeEntry(getEntryPage(*slot), protection);

            if (page == lastPage)
            {
                return StatusCode::success;
            }
        }
    }

    static StatusCode unmapRange(void*& slot, std::size_t level, std::uint64_t firstPage, std::uint64_t lastPage)
    {
        if (slot == nullptr)
        {
            return StatusCode::success;
        }

        if (auto status = makeUniqueNode(slot, level); status != StatusCode::success)
        {
            return status;
        }

        auto* node = static_cast<MemoryNode*>(slot);

        const auto entrySpan = std::uint64_t{ 1 } << (kPageShift + level * kPageTableBits);
        const auto nodeBase = firstPage & ~((entrySpan << kPageTableBits) - 1);

        const auto firstIndex = getTableIndex(firstPage, level);
        const auto lastIndex = getTableIndex(lastPage, level);

        for (auto index = firstIndex; index <= lastIndex; ++index)
        {
            auto& entry = node->entries[index];
            if (entry == nullptr)
            {
                continue;
            }

            if (level == 0)
            {
                releasePage(getEntryPage(entry));
                entry = nullptr;
                continue;
            }

            const auto childFirst = nodeBase + index * entrySpan;
            const auto childLast = childFirst + (entrySpan - kPageSize);
            const auto rangeFirst = std::max(firstPage, childFirst);
            const auto rangeLast = std::min(lastPage, childLast);

            if (rangeFirst == childFirst && rangeLast == childLast)
            {
                releaseNode(static_cast<MemoryNode*>(entry), level - 1);
                entry = nullptr;
                continue;
            }

            if (auto status = unmapRange(entry, level - 1, rangeFirst, rangeLast); status != StatusCode::success)
            {
                return status;
            }
        }

        const auto isEmpty = std::all_of(
            node->entries.begin(), node->entries.end(), [](const void* entry) { return entry == nullptr; });
        if (isEmpty)
        {
            delete node;
            slot = nullptr;
        }

        return StatusCode::success;
    }

    StatusCode unmap(CPUState* state, std::uint64_t address, std::size_t size)
    {
        std::uint64_t lastPage{};
        if (auto status = validateRegion(address, size, lastPage); status != StatusCode::success)
        {
            return status;
        }

        return unmapRange(state->memory.root, kPageTableLevels - 1, address, lastPage);
    }

    void destroy(CPUState* state)
    {
        if (state->memory.root != nullptr)
        {
            releaseNode(static_cast<MemoryNode*>(state->memory.root), kPageTableLevels - 1);
            state->memory.root = nullptr;
        }
    }

} // namespace zyemu::memory
