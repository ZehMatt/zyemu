#pragma once

#include "assembler.types.hpp"

#include <Zydis/Encoder.h>
#include <Zydis/Mnemonic.h>
#include <Zydis/Register.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <sfl/small_vector.hpp>
#include <sfl/static_vector.hpp>
#include <type_traits>
#include <variant>
#include <vector>
#include <zyemu/registers.hpp>
#include <zyemu/types.hpp>

namespace zyemu::x86
{
    class Assembler
    {
    public:
        using Node = std::variant<Instruction, Label>;
        using Nodes = sfl::static_vector<Node, 128>;

    private:
        std::int32_t _insertPos{};
        std::int32_t labelId{};
        Nodes _nodes;

    public:
        Nodes& getNodes()
        {
            return _nodes;
        }

        void setInsertPos(std::int32_t pos)
        {
            assert(pos <= _nodes.size());
            _insertPos = pos;
        }

        std::int32_t getInsertPos() const
        {
            return _insertPos;
        }

        std::int32_t getNodeCount() const
        {
            return static_cast<std::int32_t>(_nodes.size());
        }

        void clear()
        {
            _nodes.clear();
            _insertPos = 0;
            labelId = 0;
        }

        Label createLabel()
        {
            return Label{ labelId++ };
        }

        template<typename T> void insertNode(T&& node)
        {
            if (_insertPos == _nodes.size())
            {
                _nodes.emplace_back(std::forward<T>(node));
            }
            else
            {
                _nodes.emplace(_nodes.begin() + _insertPos, std::forward<T>(node));
            }
            _insertPos++;
        }

        Assembler& bind(Label label)
        {
            insertNode(label);
            return *this;
        }

        template<typename... TOperands> Assembler& emit(const Instruction& instr)
        {
            insertNode(instr);
            return *this;
        }

        template<typename... TOperands> Assembler& emit(ZydisMnemonic mnemonic, TOperands&&... operands)
        {
            insertNode(Instruction{ mnemonic, { std::forward<TOperands>(operands)... } });
            return *this;
        }

    private:
        static constexpr ZydisOperandActions kR = ZYDIS_OPERAND_ACTION_READ;
        static constexpr ZydisOperandActions kW = ZYDIS_OPERAND_ACTION_WRITE;
        static constexpr ZydisOperandActions kRW = ZYDIS_OPERAND_ACTION_READWRITE;
        static constexpr ZydisOperandActions kCW = ZYDIS_OPERAND_ACTION_CONDWRITE;
        static constexpr ZydisOperandActions kRCW = ZYDIS_OPERAND_ACTION_READ_CONDWRITE;
        static constexpr ZydisOperandVisibility kE = ZYDIS_OPERAND_VISIBILITY_EXPLICIT;
        static constexpr ZydisOperandVisibility kI = ZYDIS_OPERAND_VISIBILITY_IMPLICIT;
        static constexpr ZydisOperandVisibility kH = ZYDIS_OPERAND_VISIBILITY_HIDDEN;

        template<typename TCount> Assembler& shift(ZydisMnemonic mnemonic, const Operand& dst, const TCount& count)
        {
            if constexpr (std::is_base_of_v<Reg, TCount>)
            {
                return emit(Instruction{ mnemonic, { dst, count, rflags }, { kRW, kR, kCW }, { kE, kI, kH } });
            }
            else
            {
                return emit(Instruction{ mnemonic, { dst, count, rflags }, { kRW, kR, kW }, { kE, kE, kH } });
            }
        }

        template<typename TCount>
        Assembler& shiftDouble(ZydisMnemonic mnemonic, const Operand& dst, const Operand& src, const TCount& count)
        {
            if constexpr (std::is_base_of_v<Reg, TCount>)
            {
                return emit(Instruction{ mnemonic, { dst, src, count, rflags }, { kRW, kR, kR, kCW }, { kE, kE, kI, kH } });
            }
            else
            {
                return emit(Instruction{ mnemonic, { dst, src, count, rflags }, { kRW, kR, kR, kW }, { kE, kE, kE, kH } });
            }
        }

        Assembler& jcc(ZydisMnemonic mnemonic, const Label& label)
        {
            return emit(Instruction{ mnemonic, { label, rip, rflags }, { kR, kRW, kR }, { kE, kH, kH } });
        }

        Assembler& setcc(ZydisMnemonic mnemonic, const Operand& dst)
        {
            return emit(Instruction{ mnemonic, { dst, rflags }, { kW, kR }, { kE, kH } });
        }

        Assembler& arith(ZydisMnemonic mnemonic, const Operand& dst, const Operand& src)
        {
            return emit(Instruction{ mnemonic, { dst, src, rflags }, { kRW, kR, kW }, { kE, kE, kH } });
        }

        Assembler& compare(ZydisMnemonic mnemonic, const Operand& lhs, const Operand& rhs)
        {
            return emit(Instruction{ mnemonic, { lhs, rhs, rflags }, { kR, kR, kW }, { kE, kE, kH } });
        }

        Assembler& move(ZydisMnemonic mnemonic, const Operand& dst, const Operand& src)
        {
            return emit(Instruction{ mnemonic, { dst, src }, { kW, kR }, { kE, kE } });
        }

    public:
        Assembler& cld()
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_CLD, { rflags }, { kW }, { kH } });
        }

        Assembler& nop()
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_NOP });
        }

        template<typename TOperand> Assembler& not_(const TOperand& target)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_NOT, { target }, { kRW }, { kE } });
        }

        template<typename TOperand> Assembler& dec(const TOperand& target)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_DEC, { target, rflags }, { kRW, kW }, { kE, kH } });
        }

        Assembler& cmp(const Reg& lhs, const Reg& rhs)
        {
            return compare(ZYDIS_MNEMONIC_CMP, lhs, rhs);
        }

        Assembler& cmp(const Mem& lhs, const Reg& rhs)
        {
            return compare(ZYDIS_MNEMONIC_CMP, lhs, rhs);
        }

        Assembler& cmp(const Mem& lhs, const Imm& rhs)
        {
            return compare(ZYDIS_MNEMONIC_CMP, lhs, rhs);
        }

        Assembler& cmp(const Operand& lhs, const Operand& rhs)
        {
            return compare(ZYDIS_MNEMONIC_CMP, lhs, rhs);
        }

        template<typename TOp0, typename TOp1> Assembler& mov(const TOp0& dst, const TOp1& src)
        {
            return move(ZYDIS_MNEMONIC_MOV, dst, src);
        }

        template<typename TOp0, typename TOp1> Assembler& xchg(const TOp0& dst, const TOp1& src)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_XCHG, { dst, src }, { kRW, kRW }, { kE, kE } });
        }

        Assembler& movd(const Reg& dst, const Reg& src)
        {
            return move(ZYDIS_MNEMONIC_MOVD, dst, src);
        }

        Assembler& movd(const Reg& dst, const Mem& src)
        {
            return move(ZYDIS_MNEMONIC_MOVD, dst, src);
        }

        Assembler& movd(const Mem& dst, const Reg& src)
        {
            return move(ZYDIS_MNEMONIC_MOVD, dst, src);
        }

        Assembler& movq(const Reg& dst, const Reg& src)
        {
            return move(ZYDIS_MNEMONIC_MOVQ, dst, src);
        }

        Assembler& movq(const Reg& dst, const Mem& src)
        {
            return move(ZYDIS_MNEMONIC_MOVQ, dst, src);
        }

        Assembler& movq(const Mem& dst, const Reg& src)
        {
            return move(ZYDIS_MNEMONIC_MOVQ, dst, src);
        }

        Assembler& movups(const Reg& dst, const Reg& src)
        {
            return move(ZYDIS_MNEMONIC_MOVUPS, dst, src);
        }

        Assembler& movups(const Reg& dst, const Mem& src)
        {
            return move(ZYDIS_MNEMONIC_MOVUPS, dst, src);
        }

        Assembler& movups(const Mem& dst, const Reg& src)
        {
            return move(ZYDIS_MNEMONIC_MOVUPS, dst, src);
        }

        Assembler& vmovups(const Reg& dst, const Reg& src)
        {
            return move(ZYDIS_MNEMONIC_VMOVUPS, dst, src);
        }

        Assembler& vmovups(const Reg& dst, const Mem& src)
        {
            return move(ZYDIS_MNEMONIC_VMOVUPS, dst, src);
        }

        Assembler& vmovups(const Mem& dst, const Reg& src)
        {
            return move(ZYDIS_MNEMONIC_VMOVUPS, dst, src);
        }

        Assembler& vmovups(const Reg& dst, const Reg& mask, const Mem& src)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_VMOVUPS, { dst, mask, src }, { kW, kR, kR }, { kE, kE, kE } });
        }

        Assembler& vmovups(const Mem& dst, const Reg& mask, const Reg& src)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_VMOVUPS, { dst, mask, src }, { kW, kR, kR }, { kE, kE, kE } });
        }

        Assembler& fnsave(const Mem& dst)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_FNSAVE, { dst }, { kW }, { kE } });
        }

        Assembler& frstor(const Mem& src)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_FRSTOR, { src }, { kR }, { kE } });
        }

        Assembler& stmxcsr(const Mem& dst)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_STMXCSR, { dst }, { kW }, { kE } });
        }

        Assembler& ldmxcsr(const Mem& src)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_LDMXCSR, { src }, { kR }, { kE } });
        }

        template<typename Op0, typename Op1> Assembler& sub(const Op0& dst, const Op1& src)
        {
            return arith(ZYDIS_MNEMONIC_SUB, dst, src);
        }

        template<typename Op0, typename Op1> Assembler& add(const Op0& dst, const Op1& src)
        {
            return arith(ZYDIS_MNEMONIC_ADD, dst, src);
        }

        template<typename Op0, typename Op1> Assembler& xor_(const Op0& dst, const Op1& src)
        {
            return arith(ZYDIS_MNEMONIC_XOR, dst, src);
        }

        template<typename Op0, typename Op1> Assembler& and_(const Op0& dst, const Op1& src)
        {
            return arith(ZYDIS_MNEMONIC_AND, dst, src);
        }

        template<typename Op0, typename Op1> Assembler& ror(const Op0& dst, const Op1& src)
        {
            return shift(ZYDIS_MNEMONIC_ROR, dst, src);
        }

        template<typename Op0, typename Op1> Assembler& rol(const Op0& dst, const Op1& src)
        {
            return shift(ZYDIS_MNEMONIC_ROL, dst, src);
        }

        template<typename Op0> Assembler& lea(const Op0& dst, const Mem& src)
        {
            return move(ZYDIS_MNEMONIC_LEA, dst, src);
        }

        template<typename Op0, typename Op1> Assembler& test(const Op0& dst, const Op1& src)
        {
            return compare(ZYDIS_MNEMONIC_TEST, dst, src);
        }

        template<typename Op0> Assembler& neg(const Op0& dst)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_NEG, { dst, rflags }, { kRW, kW }, { kE, kH } });
        }

        template<typename Op0, typename Op1> Assembler& sbb(const Op0& dst, const Op1& src)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_SBB, { dst, src, rflags }, { kRW, kR, kRW }, { kE, kE, kH } });
        }

        template<typename Op0, typename Op1> Assembler& adc(const Op0& dst, const Op1& src)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_ADC, { dst, src, rflags }, { kRW, kR, kRW }, { kE, kE, kH } });
        }

        template<typename Op0, typename Op1> Assembler& sar(const Op0& dst, const Op1& src)
        {
            return shift(ZYDIS_MNEMONIC_SAR, dst, src);
        }

        template<typename Op0, typename Op1> Assembler& shl(const Op0& dst, const Op1& src)
        {
            return shift(ZYDIS_MNEMONIC_SHL, dst, src);
        }

        template<typename Op0, typename Op1> Assembler& shr(const Op0& dst, const Op1& src)
        {
            return shift(ZYDIS_MNEMONIC_SHR, dst, src);
        }

        template<typename TCount> Assembler& shld(const Operand& dst, const Operand& src, const TCount& count)
        {
            return shiftDouble(ZYDIS_MNEMONIC_SHLD, dst, src, count);
        }

        template<typename TCount> Assembler& shrd(const Operand& dst, const Operand& src, const TCount& count)
        {
            return shiftDouble(ZYDIS_MNEMONIC_SHRD, dst, src, count);
        }

        template<typename Op0, typename Op1> Assembler& or_(const Op0& dst, const Op1& src)
        {
            return arith(ZYDIS_MNEMONIC_OR, dst, src);
        }

        template<typename Op0, typename Op1> Assembler& imul(const Op0& dst, const Op1& src, const Imm& imm)
        {
            return emit(
                Instruction{ ZYDIS_MNEMONIC_IMUL, { dst, src, imm, rflags }, { kW, kR, kR, kW }, { kE, kE, kE, kH } });
        }

        template<typename Op0, typename Op1> Assembler& imul(const Op0& dst, const Op1& src, const Reg& imm)
        {
            return emit(
                Instruction{ ZYDIS_MNEMONIC_IMUL, { dst, src, imm, rflags }, { kW, kR, kR, kW }, { kE, kE, kE, kH } });
        }

        template<typename Op0, typename Op1> Assembler& imul(const Op0& dst, const Op1& src)
        {
            return arith(ZYDIS_MNEMONIC_IMUL, dst, src);
        }

        template<typename Op0> Assembler& imul(const Op0& dst)
        {
            return emit(
                Instruction{ ZYDIS_MNEMONIC_IMUL, { dst, rax, rdx, rflags }, { kR, kRW, kW, kW }, { kE, kH, kH, kH } });
        }

        Assembler& div(const Operand& src)
        {
            return emit(
                Instruction{ ZYDIS_MNEMONIC_DIV, { src, rax, rdx, rflags }, { kR, kRW, kRW, kW }, { kE, kH, kH, kH } });
        }

        template<typename Op0, typename Op1> Assembler& bt(const Op0& dst, const Op1& src)
        {
            return compare(ZYDIS_MNEMONIC_BT, dst, src);
        }

        Assembler& cmovcc(ZydisMnemonic mnemonic, const Reg& dst, const Operand& src)
        {
            return emit(Instruction{ mnemonic, { dst, src, rflags }, { kRCW, kR, kR }, { kE, kE, kH } });
        }

        Assembler& setz(const Reg& dst)
        {
            return setcc(ZYDIS_MNEMONIC_SETZ, dst);
        }

        Assembler& setnz(const Reg& dst)
        {
            return setcc(ZYDIS_MNEMONIC_SETNZ, dst);
        }

        Assembler& setb(const Reg& dst)
        {
            return setcc(ZYDIS_MNEMONIC_SETB, dst);
        }

        Assembler& sets(const Reg& dst)
        {
            return setcc(ZYDIS_MNEMONIC_SETS, dst);
        }

        Assembler& setp(const Reg& dst)
        {
            return setcc(ZYDIS_MNEMONIC_SETP, dst);
        }

        Assembler& jz(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JZ, label);
        }

        Assembler& je(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JZ, label);
        }

        Assembler& jnz(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JNZ, label);
        }

        Assembler& jb(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JB, label);
        }

        Assembler& jc(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JB, label);
        }

        Assembler& jbe(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JBE, label);
        }

        Assembler& jle(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JLE, label);
        }

        Assembler& ja(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JNBE, label);
        }

        Assembler& jns(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JNS, label);
        }

        Assembler& jne(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JNZ, label);
        }

        Assembler& jge(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JNL, label);
        }

        Assembler& jae(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JNB, label);
        }

        Assembler& js(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JS, label);
        }

        Assembler& jl(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JL, label);
        }

        Assembler& jg(const Label& label)
        {
            return jcc(ZYDIS_MNEMONIC_JNLE, label);
        }

        template<typename Op0, typename Op1> Assembler& movsx(const Op0& dst, const Op1& src)
        {
            return move(ZYDIS_MNEMONIC_MOVSX, dst, src);
        }

        template<typename Op0, typename Op1> Assembler& movsxd(const Op0& dst, const Op1& src)
        {
            return move(ZYDIS_MNEMONIC_MOVSXD, dst, src);
        }

        Assembler& movzx(const Reg& dst, const Reg& src)
        {
            return move(ZYDIS_MNEMONIC_MOVZX, dst, src);
        }

        Assembler& movzx(const Reg& dst, const Mem& src)
        {
            return move(ZYDIS_MNEMONIC_MOVZX, dst, src);
        }

        Assembler& movzx(const Reg& dst, const Operand& src)
        {
            return move(ZYDIS_MNEMONIC_MOVZX, dst, src);
        }

        Assembler& call(Imm imm)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_CALL, { imm, rip, rsp }, { kR, kRW, kRW }, { kE, kH, kH } });
        }

        Assembler& call(Reg reg)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_CALL, { reg, rip, rsp }, { kR, kRW, kRW }, { kE, kH, kH } });
        }

        Assembler& ret()
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_RET, { rip, rsp }, { kW, kRW }, { kH, kH } });
        }

        Assembler& ret(Imm imm)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_RET, { imm, rip, rsp }, { kR, kW, kRW }, { kE, kH, kH } });
        }

        Assembler& jmp(const Label& label)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_JMP, { label, rip }, { kR, kRW }, { kE, kH } });
        }

        template<typename Op0> Assembler& push(const Op0& src)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_PUSH, { src, rsp }, { kR, kRW }, { kE, kH } });
        }

        template<typename Op0> Assembler& pop(const Op0& dst)
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_POP, { dst, rsp }, { kW, kRW }, { kE, kH } });
        }

        Assembler& pushfq()
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_PUSHFQ, { rsp, rflags }, { kRW, kR }, { kH, kH } });
        }

        Assembler& popfq()
        {
            return emit(Instruction{ ZYDIS_MNEMONIC_POPFQ, { rsp, rflags }, { kRW, kW }, { kH, kH } });
        }

        Result<std::size_t> finalize(ZydisMachineMode mode, std::uint64_t baseAddress, std::byte* buffer, std::size_t bufSize);
    };

    inline Reg changeRegSize(Reg reg, std::int32_t newBitWidth, bool isHigh = false)
    {
        if (reg == Reg{})
        {
            return { ZYDIS_REGISTER_NONE };
        }

        if (isHigh)
        {
            assert(newBitWidth == 8);
        }

        const ZydisRegisterClass regClass = ZydisRegisterGetClass(reg);
        std::int32_t regId = ZydisRegisterGetId(reg);

        if (regClass == ZYDIS_REGCLASS_GPR8 && regId >= 4)
        {
            regId -= 4;
        }

        switch (regClass)
        {
            case ZYDIS_REGCLASS_GPR8:
            case ZYDIS_REGCLASS_GPR16:
            case ZYDIS_REGCLASS_GPR32:
            case ZYDIS_REGCLASS_GPR64:
            {
                switch (newBitWidth)
                {
                    case 8:
                        if (isHigh)
                        {
                            if (regId > 3)
                            {
                                assert(false);
                            }
                            return ZydisRegisterEncode(ZYDIS_REGCLASS_GPR8, regId + 4);
                        }
                        else
                        {
                            if (regId >= 4)
                            {
                                // Because hi gp8 are in the list starting at 4 we need to skip them.
                                regId = regId + 4;
                            }
                            return ZydisRegisterEncode(ZYDIS_REGCLASS_GPR8, regId);
                        }
                    case 16:
                        return ZydisRegisterEncode(ZYDIS_REGCLASS_GPR16, regId);
                    case 32:
                        return ZydisRegisterEncode(ZYDIS_REGCLASS_GPR32, regId);
                    case 64:
                        return ZydisRegisterEncode(ZYDIS_REGCLASS_GPR64, regId);
                }
                break;
            }
            case ZYDIS_REGCLASS_XMM:
            case ZYDIS_REGCLASS_YMM:
            case ZYDIS_REGCLASS_ZMM:
            {
                switch (newBitWidth)
                {
                    case 128:
                        return ZydisRegisterEncode(ZYDIS_REGCLASS_XMM, regId);
                    case 256:
                        return ZydisRegisterEncode(ZYDIS_REGCLASS_YMM, regId);
                    case 512:
                        return ZydisRegisterEncode(ZYDIS_REGCLASS_ZMM, regId);
                }
                break;
            }
            case ZYDIS_REGCLASS_MMX:
            {
                if (newBitWidth == 64)
                {
                    return ZydisRegisterEncode(ZYDIS_REGCLASS_MMX, regId);
                }
                else
                {
                    assert(false);
                }
                break;
            }
        }

        assert(false);
        return { ZYDIS_REGISTER_NONE };
    }

} // namespace zyemu::x86