#include "codecache.hpp"
#include "codegen.hpp"
#include "cpu.memory.hpp"
#include "cpu.models.hpp"
#include "internal.hpp"
#include "registers.hpp"
#include "thread.hpp"

#include <zyemu/zyemu.hpp>

namespace zyemu
{
    using namespace detail;

    Context::Context()
    {
        state = new detail::CPUState{};
    }

    Context::~Context()
    {
        assert(state != nullptr);

        if (auto res = codecache::destroyCodeCache(state); res != StatusCode::success)
        {
            assert(false);
        }

        memory::destroy(state);

        delete state;
        state = nullptr;
    }

    StatusCode Context::setMode(ZydisMachineMode mode)
    {
        ZydisStackWidth stackWidth{};
        switch (mode)
        {
            case ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64:
                stackWidth = ZydisStackWidth::ZYDIS_STACK_WIDTH_64;
                break;
            case ZydisMachineMode::ZYDIS_MACHINE_MODE_LEGACY_32:
                [[fallthrough]];
            case ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_COMPAT_32:
                stackWidth = ZydisStackWidth::ZYDIS_STACK_WIDTH_32;
                break;
            case ZydisMachineMode::ZYDIS_MACHINE_MODE_LEGACY_16:
                [[fallthrough]];
            case ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_COMPAT_16:
                stackWidth = ZydisStackWidth::ZYDIS_STACK_WIDTH_16;
                break;
            default:
                return StatusCode::invalidMode;
        }

        if (auto status = ZydisDecoderInit(&state->decoder, mode, stackWidth); status != ZYAN_STATUS_SUCCESS)
        {
            return StatusCode::invalidMode;
        }

        if (auto status = ZydisDecoderInit(&state->ldeDecoder, mode, stackWidth); status != ZYAN_STATUS_SUCCESS)
        {
            return StatusCode::invalidMode;
        }

        ZydisDecoderEnableMode(&state->ldeDecoder, ZYDIS_DECODER_MODE_MINIMAL, true);

        if (state->mode != mode)
        {
            clearCodeCache();
        }

        state->mode = mode;
        return StatusCode::success;
    }

    StatusCode Context::setCpuModel(CpuModel model)
    {
        if (!models::isValidModel(model))
        {
            return StatusCode::invalidArgument;
        }

        if (state->cpuModel != model)
        {
            state->cpuModel = model;
            clearCodeCache();
        }

        return StatusCode::success;
    }

    void Context::setMemReadHandler(MemoryReadHandler callback, void* userData)
    {
        state->memReadHandler = callback;
        state->memReadUserData = userData;
    }

    void Context::setMemWriteHandler(MemoryWriteHandler callback, void* userData)
    {
        state->memWriteHandler = callback;
        state->memWriteUserData = userData;
    }

    void Context::clearCodeCache()
    {
        state->cacheEntries.clear();
        state->flagFixups.clear();
        for (auto& region : state->cacheRegions)
        {
            region.size = 0;
#ifdef _DEBUG
            std::memset(region.data, 0xCC, region.capacity);
#endif
        }
    }

    ThreadId Context::createThread()
    {
        const auto initThread = [&](ThreadData& th, ThreadId tid) {
            th.state = ThreadState::idle;
            th.context = {};
            th.context.cpuState = state;
            th.context.tid = tid;
        };

        for (std::size_t i = 0; i < this->state->threads.size(); ++i)
        {
            ThreadData& th = state->threads[i];
            if (th.state != detail::ThreadState::dead)
            {
                continue;
            }

            const auto tid = static_cast<ThreadId>(i);
            initThread(th, tid);

            return tid;
        }

        const auto tid = static_cast<ThreadId>(state->threads.size());
        auto& th = state->threads.emplace_back();

        initThread(th, tid);

        return tid;
    }

    static ThreadData* getThread(detail::CPUState* state, ThreadId tid)
    {
        const auto idx = static_cast<std::size_t>(tid);
        if (idx >= state->threads.size())
        {
            return nullptr;
        }
        return &state->threads[idx];
    }

    void Context::destroyThread(ThreadId tid)
    {
        const auto idx = static_cast<std::size_t>(tid);
        if (idx >= state->threads.size())
        {
            return;
        }

        ThreadData& th = state->threads[idx];
        th.state = ThreadState::dead;
    }

    static RegInfo getThreadRegInfo(CPUState* state, const ThreadContext& ctx, Reg reg)
    {
        auto regInfo = getContextRegInfo(state->mode, reg);
        if (reg.isMmx())
        {
            const auto top = (ctx.x87.status >> 11) & 7;
            const auto physicalIdx = ZydisRegisterGetId(reg.value);
            const auto stackIdx = (physicalIdx - top) & 7;
            const auto regsOffset = offsetof(ThreadContext, x87) + offsetof(X87State, regs);
            regInfo.offset = static_cast<std::uint16_t>(regsOffset + stackIdx * sizeof(X87State::Reg));
            regInfo.base = regInfo.offset;
        }
        return regInfo;
    }

    StatusCode Context::setRegData(ThreadId tid, Reg reg, std::span<const std::byte> data)
    {
        auto* th = getThread(state, tid);
        if (!th)
        {
            return StatusCode::invalidThread;
        }

        const auto regInfo = getThreadRegInfo(state, th->context, reg);
        if (regInfo.offset == 0)
        {
            return StatusCode::invalidRegister;
        }

        if (data.size() != regInfo.bitSize / 8)
        {
            return StatusCode::invalidRegister;
        }

        std::memcpy(reinterpret_cast<std::byte*>(&th->context) + regInfo.offset, data.data(), data.size());

        return StatusCode::success;
    }

    StatusCode Context::getRegData(ThreadId tid, Reg reg, std::span<std::byte> buffer)
    {
        auto* th = getThread(state, tid);
        if (!th)
        {
            return StatusCode::invalidThread;
        }

        const auto regInfo = getThreadRegInfo(state, th->context, reg);
        if (regInfo.offset == 0)
        {
            return StatusCode::invalidRegister;
        }

        if (buffer.size() != regInfo.bitSize / 8)
        {
            return StatusCode::invalidRegister;
        }

        std::memcpy(buffer.data(), reinterpret_cast<std::byte*>(&th->context) + regInfo.offset, buffer.size());

        return StatusCode::success;
    }

    using DecodedInstructionData = std::pair<InstructionData, ZydisMnemonic>;

    static Result<DecodedInstructionData> getInstructionData(CPUState* state, ThreadId tid, std::uint64_t address)
    {
        InstructionData instrData{};
        ZydisDecodedInstruction instr;

        // TODO: Make this an option to either emulate byte by byte or read in chunks.
        const auto fastDecode = true;
        const auto optimalReadSize = fastDecode ? 8 : 1;

        for (std::uint8_t i = 0U; i < 15U;)
        {
            // Cap the size near page boundary.
            const auto pageOffset = (address + i) & 0xFFF;
            const auto readSize = std::min<std::size_t>({ optimalReadSize, 0x1000 - pageOffset, instrData.data.size() - i });

            if (auto status = memory::readMemory(
                    state, tid, address + i, instrData.buffer().data() + i, readSize, MemoryProtection::execute);
                status != StatusCode::success)
            {
                return status;
            }

            auto status = ZydisDecoderDecodeInstruction(
                &state->ldeDecoder, nullptr, instrData.buffer().data(), i + readSize, &instr);
            if (status == ZYAN_STATUS_SUCCESS)
            {
                instrData.length = instr.length;
                return DecodedInstructionData{ instrData, instr.mnemonic };
            }
            else if (status == ZYDIS_STATUS_NO_MORE_DATA)
            {
                i += readSize;
                continue;
            }
            else
            {
                return StatusCode::invalidInstruction;
            }
        }

        return StatusCode::invalidInstruction;
    }

    static StatusCode execute(CPUState* state, ThreadContext& ctx, CodeCacheFunc func, const FlagFixup* fixup)
    {
        if (fixup == nullptr)
        {
            return func(&ctx);
        }

        const auto snapshot = models::captureFlags(state, ctx, *fixup);
        const auto status = func(&ctx);
        if (status == StatusCode::success)
        {
            models::applyFlags(state, ctx, *fixup, snapshot);
        }
        return status;
    }

    StatusCode Context::step(ThreadId tid)
    {
        auto* th = getThread(state, tid);
        if (!th)
        {
            return StatusCode::invalidThread;
        }

        auto& ctx = th->context;

        const auto rip = ctx.rip;

        // Check for existing code cache entry.
        if (const auto* cacheEntry = state->cacheEntries.find(rip); cacheEntry != nullptr)
        {
            const auto length = cacheEntry->instrData.length;

            std::array<std::byte, 16> currentBytes;
            if (auto status = memory::readMemory(state, tid, rip, currentBytes.data(), length, MemoryProtection::execute);
                status != StatusCode::success)
            {
                return status;
            }

            if (std::memcmp(currentBytes.data(), cacheEntry->instrData.data.data(), length) == 0)
            {
                if (const auto& instrHook = state->instrHooks[cacheEntry->mnemonic]; instrHook.callback != nullptr)
                {
                    return instrHook.callback(*this, tid, rip, instrHook.userData);
                }

                return execute(state, ctx, cacheEntry->func, cacheEntry->flagFixup);
            }
        }

        const auto instrDataRes = getInstructionData(state, tid, rip);
        if (!instrDataRes)
        {
            return instrDataRes.getError();
        }

        // Call instruction hook if any.
        if (const auto& instrHook = state->instrHooks[instrDataRes->second]; instrHook.callback != nullptr)
        {
            return instrHook.callback(*this, tid, rip, instrHook.userData);
        }

        // Generate code cache entry
        auto result = codegen::generate(state, rip, instrDataRes->first);
        if (!result)
        {
            return result.getError();
        }

        const auto* newEntry = state->cacheEntries.find(rip);
        const auto execRes = execute(state, ctx, result.getValue(), newEntry != nullptr ? newEntry->flagFixup : nullptr);
        if (execRes != StatusCode::success)
        {
            return execRes;
        }

        return StatusCode::success;
    }

    StatusCode Context::mapMemory(std::uint64_t address, std::size_t size, MemoryProtection protection)
    {
        return memory::map(state, address, size, protection);
    }

    StatusCode Context::protectMemory(std::uint64_t address, std::size_t size, MemoryProtection protection)
    {
        return memory::protect(state, address, size, protection);
    }

    StatusCode Context::unmapMemory(std::uint64_t address, std::size_t size)
    {
        return memory::unmap(state, address, size);
    }

    StatusCode Context::writeMem(std::uint64_t address, std::span<const std::byte> data)
    {
        if (data.empty())
        {
            return StatusCode::success;
        }

        return memory::writeMemory(state, ThreadId::invalid, address, data.data(), data.size(), MemoryProtection::none);
    }

    StatusCode Context::readMem(std::uint64_t address, std::span<std::byte> buffer)
    {
        if (buffer.empty())
        {
            return StatusCode::success;
        }

        return memory::readMemory(state, ThreadId::invalid, address, buffer.data(), buffer.size(), MemoryProtection::none);
    }

    void Context::setInstructionHook(ZydisMnemonic mnemonic, InstructionHook callback, void* userData)
    {
        if (callback == nullptr)
        {
            state->instrHooks[mnemonic] = {};
        }
        else
        {
            state->instrHooks[mnemonic] = { callback, userData };
        }
    }

} // namespace zyemu
