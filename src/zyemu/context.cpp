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
        state->owner = this;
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
                [[fallthrough]];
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
            clearCodeCache(false);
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
            clearCodeCache(false);
        }

        return StatusCode::success;
    }

    void Context::setUserData(void* userData)
    {
        state->userData = userData;
    }

    void* Context::getUserData() const
    {
        return state->userData;
    }

    void Context::setMemReadHandler(MemoryReadHandler callback, void* userData /*= nullptr*/)
    {
        state->memReadHandler = callback;
        state->memReadUserData = userData;
    }

    void Context::setMemWriteHandler(MemoryWriteHandler callback, void* userData /*= nullptr*/)
    {
        state->memWriteHandler = callback;
        state->memWriteUserData = userData;
    }

    void Context::clearCodeCache(bool releaseMemory)
    {
        if (releaseMemory)
        {
            codecache::destroyCodeCache(state);
        }
        else
        {
            state->cacheEntries.clear();
            for (auto& region : state->cacheRegions)
            {
                region.size = 0;
#ifdef _DEBUG
                std::memset(region.data, 0xCC, region.capacity);
#endif
            }
        }
    }

    constexpr ThreadId makeThreadId(std::uint8_t version, std::uint32_t index)
    {
        assert((index & 0xFF000000u) == 0);

        std::uint32_t res = index;
        res <<= 8;
        res |= version;

        return static_cast<ThreadId>(res);
    }

    constexpr std::uint32_t getThreadIndex(ThreadId id)
    {
        return static_cast<std::uint32_t>(id) >> 8;
    }

    constexpr std::uint8_t getThreadVersion(ThreadId id)
    {
        return static_cast<std::uint8_t>(static_cast<std::uint32_t>(id) & 0xFFu);
    }

    constexpr std::uint8_t nextThreadVersion(std::uint8_t current)
    {
        current++;
        if (current == 0xFF)
            return 0;
        return current;
    }

    ThreadId Context::createThread()
    {
        const auto initThread = [&](ThreadData& th, std::uint8_t version, std::uint32_t index) {
            th.state = ThreadState::idle;
            th.owner = this;
            th.version = version;
            th.context = {};
            th.context.cpuState = state;
            th.context.tid = makeThreadId(version, index);
        };

        for (std::size_t i = 0; i < this->state->threads.size(); ++i)
        {
            ThreadData& th = state->threads[i];
            if (th.state != ThreadState::dead)
            {
                continue;
            }

            const auto threadVersion = nextThreadVersion(th.version);
            const auto threadIndex = static_cast<std::uint32_t>(i);
            initThread(th, threadVersion, threadIndex);

            return th.context.tid;
        }

        const auto threadIndex = static_cast<std::uint32_t>(state->threads.size());
        auto& th = state->threads.emplace_back();

        const auto threadVersion = nextThreadVersion(th.version);

        initThread(th, threadVersion, threadIndex);

        return th.context.tid;
    }

    static ThreadData* getThreadDirect(detail::CPUState* state, ThreadId tid)
    {
        const auto idx = getThreadIndex(tid);
        if (idx >= state->threads.size())
        {
            assert(false);
            return nullptr;
        }

        auto& th = state->threads[idx];

        // Check handle to ensure version matches.
        if (th.context.tid != tid)
        {
            assert(false);
            return nullptr;
        }

        assert(getThreadVersion(tid) == th.version);

        return &th;
    }

    static ThreadData* getThread(detail::CPUState* state, ThreadId tid)
    {
        auto* th = getThreadDirect(state, tid);
        if (th == nullptr)
        {
            return nullptr;
        }

        if (th->state == ThreadState::dead)
        {
            return nullptr;
        }

        return th;
    }

    StatusCode Context::destroyThread(ThreadId tid)
    {
        auto* th = getThread(state, tid);
        if (!th)
        {
            return StatusCode::invalidThread;
        }

        th->state = ThreadState::dead;

        return StatusCode::success;
    }

    ThreadState Context::getThreadState(ThreadId tid)
    {
        auto* th = getThreadDirect(state, tid);
        if (!th)
        {
            return ThreadState::invalid;
        }

        return th->state;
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

    StatusCode Context::setSegmentBase(ThreadId tid, x86::Seg seg, std::uint64_t base)
    {
        auto* th = getThread(state, tid);
        if (!th)
        {
            return StatusCode::invalidThread;
        }

        switch (seg.value)
        {
            case ZYDIS_REGISTER_FS:
                th->context.fsBase = base;
                return StatusCode::success;
            case ZYDIS_REGISTER_GS:
                th->context.gsBase = base;
                return StatusCode::success;
            default:
                return StatusCode::invalidSegment;
        }
    }

    Result<std::uint64_t> Context::getSegmentBase(ThreadId tid, x86::Seg seg)
    {
        auto* th = getThread(state, tid);
        if (!th)
        {
            return StatusCode::invalidThread;
        }

        switch (seg.value)
        {
            case ZYDIS_REGISTER_FS:
                return th->context.fsBase;
            case ZYDIS_REGISTER_GS:
                return th->context.gsBase;
            case ZYDIS_REGISTER_ES:
            case ZYDIS_REGISTER_CS:
            case ZYDIS_REGISTER_SS:
            case ZYDIS_REGISTER_DS:
                return std::uint64_t{ 0 };
            default:
                return StatusCode::invalidSegment;
        }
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

                // Zero pad unused bytes.
                std::memset(instrData.data.data() + instr.length, 0, instrData.data.size() - instr.length);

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

    static StatusCode completeStep(StatusCode status, bool singleStep)
    {
        if (status == StatusCode::success && singleStep)
        {
            return StatusCode::exceptionSingleStep;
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
        const bool singleStep = (ctx.flags & ZYDIS_CPUFLAG_TF) != 0;

        // Check for existing code cache entry.
        if (const auto* cacheEntry = state->cacheEntries.find(rip); cacheEntry != nullptr)
        {
            InstructionData currentBytes{};
            currentBytes.length = cacheEntry->instrData.length;

            if (auto status = memory::readMemory(
                    state, tid, rip, currentBytes.data.data(), currentBytes.length, MemoryProtection::execute);
                status != StatusCode::success)
            {
                return status;
            }

            if (currentBytes == cacheEntry->instrData)
            {
                if (const auto& instrHook = state->instrHooks[cacheEntry->mnemonic]; instrHook.callback != nullptr)
                {
                    return completeStep(instrHook.callback(*this, tid, rip, instrHook.userData), singleStep);
                }

                const auto& func = cacheEntry->func;
                return completeStep(func(&ctx), singleStep);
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
            return completeStep(instrHook.callback(*this, tid, rip, instrHook.userData), singleStep);
        }

        // Generate code cache entry
        auto result = codegen::generate(state, rip, instrDataRes->first);
        if (!result)
        {
            return result.getError();
        }

        const auto execRes = result.getValue()(&ctx);
        if (execRes != StatusCode::success)
        {
            return execRes;
        }

        return completeStep(StatusCode::success, singleStep);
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
