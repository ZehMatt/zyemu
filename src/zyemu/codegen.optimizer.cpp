#include "codegen.hpp"

#include "assembler.hpp"

#include <Zydis/Register.h>
#include <algorithm>
#include <functional>
#include <limits>
#include <optional>
#include <sfl/small_vector.hpp>
#include <variant>

namespace zyemu::codegen
{
    namespace
    {
        struct OperandUse
        {
            std::size_t node{};
            sfl::small_vector<std::size_t, 4> operands;
        };

        bool isGpRegister(Reg reg)
        {
            switch (ZydisRegisterGetClass(reg.value))
            {
                case ZYDIS_REGCLASS_GPR8:
                case ZYDIS_REGCLASS_GPR16:
                case ZYDIS_REGCLASS_GPR32:
                case ZYDIS_REGCLASS_GPR64:
                    return true;
                default:
                    break;
            }
            return false;
        }

        Reg getRoot(ZydisMachineMode mode, Reg reg)
        {
            if (!isGpRegister(reg))
            {
                return Reg{};
            }
            return Reg{ ZydisRegisterGetLargestEnclosing(mode, reg.value) };
        }

        bool isFullWidth(ZydisMachineMode mode, Reg reg)
        {
            return isGpRegister(reg) && getRoot(mode, reg) == reg;
        }

        bool isLiveAtReturn(Reg root)
        {
            switch (root.value)
            {
                case ZYDIS_REGISTER_RAX:
                case ZYDIS_REGISTER_RBX:
                case ZYDIS_REGISTER_RBP:
                case ZYDIS_REGISTER_RSP:
                case ZYDIS_REGISTER_RSI:
                case ZYDIS_REGISTER_RDI:
                case ZYDIS_REGISTER_R12:
                case ZYDIS_REGISTER_R13:
                case ZYDIS_REGISTER_R14:
                case ZYDIS_REGISTER_R15:
                case ZYDIS_REGISTER_EAX:
                case ZYDIS_REGISTER_EBX:
                case ZYDIS_REGISTER_EBP:
                case ZYDIS_REGISTER_ESP:
                case ZYDIS_REGISTER_ESI:
                case ZYDIS_REGISTER_EDI:
                    return true;
                default:
                    break;
            }
            return false;
        }

        bool hasHighByteRegister(const Instruction& instr)
        {
            for (const auto& op : instr.operands)
            {
                if (const auto* reg = std::get_if<Reg>(&op); reg != nullptr && reg->isGp8Hi())
                {
                    return true;
                }
            }
            return false;
        }

        enum class OperandRef : std::uint8_t
        {
            none,
            reg,
            address,
        };

        OperandRef getOperandRef(ZydisMachineMode mode, const Operand& op, Reg root)
        {
            if (const auto* reg = std::get_if<Reg>(&op); reg != nullptr && getRoot(mode, *reg) == root)
            {
                return OperandRef::reg;
            }
            if (const auto* mem = std::get_if<Mem>(&op);
                mem != nullptr && (getRoot(mode, mem->base) == root || getRoot(mode, mem->index) == root))
            {
                return OperandRef::address;
            }
            return OperandRef::none;
        }

        bool isDescribed(const Instruction& instr)
        {
            for (std::size_t i = 0; i < instr.operands.size(); ++i)
            {
                if (instr.visibility[i] == ZYDIS_OPERAND_VISIBILITY_INVALID)
                {
                    return false;
                }
            }
            return true;
        }

        bool accessesRegisterClass(const Instruction& instr, ZydisRegisterClass regClass, ZydisOperandActions mask)
        {
            for (std::size_t i = 0; i < instr.operands.size(); ++i)
            {
                const auto* reg = std::get_if<Reg>(&instr.operands[i]);
                if (reg != nullptr && ZydisRegisterGetClass(reg->value) == regClass && (instr.actions[i] & mask) != 0)
                {
                    return true;
                }
            }
            return false;
        }

        bool isBranch(const Instruction& instr)
        {
            return accessesRegisterClass(instr, ZYDIS_REGCLASS_IP, ZYDIS_OPERAND_ACTION_MASK_WRITE);
        }

        bool readsFlags(const Instruction& instr)
        {
            return accessesRegisterClass(instr, ZYDIS_REGCLASS_FLAGS, ZYDIS_OPERAND_ACTION_MASK_READ);
        }

        bool usesRegister(ZydisMachineMode mode, const Instruction& instr, Reg root)
        {
            for (const auto& op : instr.operands)
            {
                if (getOperandRef(mode, op, root) != OperandRef::none)
                {
                    return true;
                }
            }
            return false;
        }

        bool writesRegister(ZydisMachineMode mode, const Instruction& instr, Reg root)
        {
            for (std::size_t i = 0; i < instr.operands.size(); ++i)
            {
                if ((instr.actions[i] & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0
                    && getOperandRef(mode, instr.operands[i], root) == OperandRef::reg)
                {
                    return true;
                }
            }
            return false;
        }

        Reg renameRegister(ZydisMachineMode mode, Reg reg, Reg from, Reg to)
        {
            if (getRoot(mode, reg) != from)
            {
                return reg;
            }
            return x86::changeRegSize(to, ZydisRegisterGetWidth(mode, reg.value));
        }

        void renameOperand(ZydisMachineMode mode, Operand& op, Reg from, Reg to)
        {
            if (auto* reg = std::get_if<Reg>(&op); reg != nullptr)
            {
                *reg = renameRegister(mode, *reg, from, to);
            }
            else if (auto* mem = std::get_if<Mem>(&op); mem != nullptr)
            {
                mem->base = renameRegister(mode, mem->base, from, to);
                mem->index = renameRegister(mode, mem->index, from, to);
            }
        }

        using LabelSet = sfl::small_vector<std::int32_t, 8>;

        LabelSet getReferencedLabels(const x86::Assembler::Nodes& nodes)
        {
            LabelSet labels;
            for (const auto& node : nodes)
            {
                const auto* instr = std::get_if<Instruction>(&node);
                if (instr == nullptr)
                {
                    continue;
                }

                for (const auto& op : instr->operands)
                {
                    if (const auto* label = std::get_if<Label>(&op); label != nullptr)
                    {
                        labels.push_back(label->id);
                    }
                    else if (const auto* mem = std::get_if<Mem>(&op); mem != nullptr && mem->label.isValid())
                    {
                        labels.push_back(mem->label.id);
                    }
                }
            }
            return labels;
        }

        bool tryEliminateMove(
            ZydisMachineMode mode, x86::Assembler::Nodes& nodes, std::size_t index, const LabelSet& referencedLabels)
        {
            const auto* instr = std::get_if<Instruction>(&nodes[index]);
            if (instr == nullptr || instr->mnemonic != ZYDIS_MNEMONIC_MOV || instr->operands.size() != 2)
            {
                return false;
            }

            const auto* dst = std::get_if<Reg>(&instr->operands[0]);
            const auto* src = std::get_if<Reg>(&instr->operands[1]);
            if (dst == nullptr || src == nullptr || !isFullWidth(mode, *dst) || !isFullWidth(mode, *src))
            {
                return false;
            }

            const auto from = *dst;
            const auto to = *src;
            if (from == to)
            {
                return true;
            }

            const auto stackPointer = Reg{ ZydisRegisterGetLargestEnclosing(mode, ZYDIS_REGISTER_SP) };
            if (from == stackPointer || to == stackPointer)
            {
                return false;
            }

            sfl::small_vector<OperandUse, 16> uses;
            bool sourceChanged = false;
            bool dead = false;

            for (std::size_t i = index + 1; i < nodes.size() && !dead; ++i)
            {
                if (const auto* label = std::get_if<Label>(&nodes[i]); label != nullptr)
                {
                    if (std::ranges::contains(referencedLabels, label->id))
                    {
                        return false;
                    }
                    continue;
                }

                const auto& next = std::get<Instruction>(nodes[i]);

                if (next.mnemonic == ZYDIS_MNEMONIC_RET)
                {
                    if (isLiveAtReturn(from))
                    {
                        return false;
                    }
                    dead = true;
                    break;
                }

                if (!isDescribed(next) || isBranch(next))
                {
                    return false;
                }

                OperandUse use{};
                use.node = i;
                bool fullWrite = false;

                for (std::size_t p = 0; p < next.operands.size(); ++p)
                {
                    const auto ref = getOperandRef(mode, next.operands[p], from);
                    if (ref == OperandRef::none)
                    {
                        continue;
                    }

                    if (next.visibility[p] != ZYDIS_OPERAND_VISIBILITY_EXPLICIT)
                    {
                        return false;
                    }

                    if (ref == OperandRef::address)
                    {
                        use.operands.push_back(p);
                        continue;
                    }

                    const auto actions = next.actions[p];
                    if ((actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0)
                    {
                        const auto width = ZydisRegisterGetWidth(mode, std::get<Reg>(next.operands[p]).value);
                        if ((actions & (ZYDIS_OPERAND_ACTION_MASK_READ | ZYDIS_OPERAND_ACTION_CONDWRITE)) != 0 || width < 32)
                        {
                            return false;
                        }
                        fullWrite = true;
                        continue;
                    }

                    if ((actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0)
                    {
                        use.operands.push_back(p);
                    }
                }

                if (!use.operands.empty())
                {
                    if (sourceChanged || hasHighByteRegister(next))
                    {
                        return false;
                    }
                    uses.push_back(use);
                }

                if (fullWrite)
                {
                    dead = true;
                }

                if (writesRegister(mode, next, to))
                {
                    sourceChanged = true;
                }
            }

            if (!dead)
            {
                return false;
            }

            for (const auto& use : uses)
            {
                auto& target = std::get<Instruction>(nodes[use.node]);
                for (const auto operandIndex : use.operands)
                {
                    renameOperand(mode, target.operands[operandIndex], from, to);
                }
            }

            return true;
        }

        bool isRegisterOperand(const Instruction& instr, std::size_t index, Reg reg)
        {
            if (index >= instr.operands.size())
            {
                return false;
            }
            const auto* op = std::get_if<Reg>(&instr.operands[index]);
            return op != nullptr && *op == reg;
        }

        const Mem* getMemOperand(const Instruction& instr, std::size_t index)
        {
            if (index >= instr.operands.size())
            {
                return nullptr;
            }
            return std::get_if<Mem>(&instr.operands[index]);
        }

        bool isFrameSlot(const Mem* mem, Reg frame)
        {
            return mem != nullptr && mem->base == frame && mem->index == Reg{} && !mem->label.isValid();
        }

        void removeNops(x86::Assembler::Nodes& nodes)
        {
            const auto isNop = [](const x86::Assembler::Node& node) {
                const auto* instr = std::get_if<Instruction>(&node);
                return instr != nullptr && instr->mnemonic == ZYDIS_MNEMONIC_NOP;
            };
            nodes.erase(std::remove_if(nodes.begin(), nodes.end(), isNop), nodes.end());
        }

        void removeUnusedSaves(GeneratorState& state, x86::Assembler::Nodes& nodes)
        {
            const auto mode = state.mode;
            const auto frame = state.needsFrame ? state.regStackFrame : Reg{ x86::rsp };

            for (const auto& node : nodes)
            {
                if (const auto* instr = std::get_if<Instruction>(&node); instr != nullptr && !isDescribed(*instr))
                {
                    return;
                }
            }

            sfl::small_vector<std::size_t, 16> removed;

            for (const Reg reg : { Reg{ x86::rbx }, Reg{ x86::rbp }, Reg{ x86::rsi }, Reg{ x86::rdi }, Reg{ x86::r12 },
                                   Reg{ x86::r13 }, Reg{ x86::r14 }, Reg{ x86::r15 } })
            {
                if (reg == frame)
                {
                    continue;
                }

                std::optional<std::size_t> saveIndex;
                std::optional<std::size_t> restoreIndex;
                bool otherUse = false;

                for (std::size_t i = 0; i < nodes.size() && !otherUse; ++i)
                {
                    const auto* instr = std::get_if<Instruction>(&nodes[i]);
                    if (instr == nullptr || !usesRegister(mode, *instr, reg))
                    {
                        continue;
                    }

                    const bool isMov = instr->mnemonic == ZYDIS_MNEMONIC_MOV && instr->operands.size() == 2;
                    if (isMov && !saveIndex && isFrameSlot(getMemOperand(*instr, 0), frame)
                        && isRegisterOperand(*instr, 1, reg))
                    {
                        saveIndex = i;
                    }
                    else if (
                        isMov && saveIndex && !restoreIndex && isRegisterOperand(*instr, 0, reg)
                        && isFrameSlot(getMemOperand(*instr, 1), frame)
                        && getMemOperand(*instr, 1)->disp == getMemOperand(std::get<Instruction>(nodes[*saveIndex]), 0)->disp)
                    {
                        restoreIndex = i;
                    }
                    else
                    {
                        otherUse = true;
                    }
                }

                if (otherUse || !saveIndex || !restoreIndex)
                {
                    continue;
                }

                removed.push_back(*saveIndex);
                removed.push_back(*restoreIndex);
            }

            std::ranges::sort(removed, std::greater<>{});
            for (const auto index : removed)
            {
                nodes.erase(nodes.begin() + index);
            }
        }

        const Mem* getSelfOffset(ZydisMachineMode mode, const Instruction& instr)
        {
            if (instr.mnemonic != ZYDIS_MNEMONIC_LEA || instr.operands.size() != 2)
            {
                return nullptr;
            }

            const auto* reg = std::get_if<Reg>(&instr.operands[0]);
            const auto* mem = std::get_if<Mem>(&instr.operands[1]);
            if (reg == nullptr || mem == nullptr || !isFullWidth(mode, *reg) || mem->base != *reg || mem->index != Reg{}
                || mem->label.isValid())
            {
                return nullptr;
            }

            return mem;
        }

        void mergeOffsetAdjustments(ZydisMachineMode mode, x86::Assembler::Nodes& nodes)
        {
            std::size_t i = 0;
            while (i + 1 < nodes.size())
            {
                auto* first = std::get_if<Instruction>(&nodes[i]);
                const auto* second = std::get_if<Instruction>(&nodes[i + 1]);
                if (first == nullptr || second == nullptr)
                {
                    ++i;
                    continue;
                }

                const auto* firstMem = getSelfOffset(mode, *first);
                const auto* secondMem = getSelfOffset(mode, *second);
                if (firstMem == nullptr || secondMem == nullptr || firstMem->base != secondMem->base)
                {
                    ++i;
                    continue;
                }

                const auto combined = firstMem->disp + secondMem->disp;
                if (combined < std::numeric_limits<std::int32_t>::min() || combined > std::numeric_limits<std::int32_t>::max())
                {
                    ++i;
                    continue;
                }

                if (combined == 0)
                {
                    nodes.erase(nodes.begin() + i, nodes.begin() + i + 2);
                    continue;
                }

                std::get<Mem>(first->operands[1]).disp = combined;
                nodes.erase(nodes.begin() + i + 1);
            }
        }

        bool areFlagsDeadAfter(const x86::Assembler::Nodes& nodes, std::size_t index, const LabelSet& referencedLabels)
        {
            for (std::size_t i = index + 1; i < nodes.size(); ++i)
            {
                if (const auto* label = std::get_if<Label>(&nodes[i]); label != nullptr)
                {
                    if (std::ranges::contains(referencedLabels, label->id))
                    {
                        return false;
                    }
                    continue;
                }

                const auto& instr = std::get<Instruction>(nodes[i]);
                if (instr.mnemonic == ZYDIS_MNEMONIC_RET)
                {
                    return true;
                }

                if (!isDescribed(instr) || isBranch(instr) || readsFlags(instr))
                {
                    return false;
                }
            }
            return false;
        }

        void rewriteZeroMoves(ZydisMachineMode mode, x86::Assembler::Nodes& nodes, const LabelSet& referencedLabels)
        {
            for (std::size_t i = 0; i < nodes.size(); ++i)
            {
                auto* instr = std::get_if<Instruction>(&nodes[i]);
                if (instr == nullptr || instr->mnemonic != ZYDIS_MNEMONIC_MOV || instr->operands.size() != 2)
                {
                    continue;
                }

                const auto* reg = std::get_if<Reg>(&instr->operands[0]);
                const auto* imm = std::get_if<Imm>(&instr->operands[1]);
                if (reg == nullptr || imm == nullptr || imm->value != 0 || !isGpRegister(*reg)
                    || ZydisRegisterGetWidth(mode, reg->value) < 32)
                {
                    continue;
                }

                if (!areFlagsDeadAfter(nodes, i, referencedLabels))
                {
                    continue;
                }

                const auto reg32 = x86::changeRegSize(*reg, 32);
                *instr = Instruction{ ZYDIS_MNEMONIC_XOR,
                                      { reg32, reg32, x86::rflags },
                                      { ZYDIS_OPERAND_ACTION_READWRITE, ZYDIS_OPERAND_ACTION_READ, ZYDIS_OPERAND_ACTION_WRITE },
                                      { ZYDIS_OPERAND_VISIBILITY_EXPLICIT, ZYDIS_OPERAND_VISIBILITY_EXPLICIT,
                                        ZYDIS_OPERAND_VISIBILITY_HIDDEN } };
            }
        }

        void simplifyMoves(GeneratorState& state, x86::Assembler::Nodes& nodes, const LabelSet& referencedLabels)
        {
            std::size_t index = 0;
            while (index < nodes.size())
            {
                if (tryEliminateMove(state.mode, nodes, index, referencedLabels))
                {
                    nodes.erase(nodes.begin() + index);
                    continue;
                }
                ++index;
            }
        }

    } // namespace

    StatusCode optimize(GeneratorState& state)
    {
        auto& ar = state.assembler;
        auto& nodes = ar.getNodes();
        const auto referencedLabels = getReferencedLabels(nodes);

        removeNops(nodes);
        simplifyMoves(state, nodes, referencedLabels);
        removeUnusedSaves(state, nodes);
        mergeOffsetAdjustments(state.mode, nodes);
        rewriteZeroMoves(state.mode, nodes, referencedLabels);

        ar.setInsertPos(ar.getNodeCount());

        return StatusCode::success;
    }

} // namespace zyemu::codegen
