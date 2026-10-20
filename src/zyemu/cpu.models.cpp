#include "cpu.models.hpp"

#include "cpu.memory.hpp"
#include "platform.hpp"
#include "thread.hpp"

#include <algorithm>
#include <bit>
#include <cstring>

namespace zyemu::models
{
    using namespace detail;

    namespace
    {
        struct FeatureBit
        {
            std::uint32_t leaf{};
            std::uint8_t subleaf{};
            std::uint8_t reg{};
            std::uint8_t bit{};
        };

        constexpr std::uint8_t kEax = 0;
        constexpr std::uint8_t kEbx = 1;
        constexpr std::uint8_t kEcx = 2;
        constexpr std::uint8_t kEdx = 3;

        constexpr FeatureBit kFpu{ 1, 0, kEdx, 0 };
        constexpr FeatureBit kCmov{ 1, 0, kEdx, 15 };
        constexpr FeatureBit kClfsh{ 1, 0, kEdx, 19 };
        constexpr FeatureBit kMmx{ 1, 0, kEdx, 23 };
        constexpr FeatureBit kFxsr{ 1, 0, kEdx, 24 };
        constexpr FeatureBit kSse{ 1, 0, kEdx, 25 };
        constexpr FeatureBit kSse2{ 1, 0, kEdx, 26 };
        constexpr FeatureBit kSse3{ 1, 0, kEcx, 0 };
        constexpr FeatureBit kPclmul{ 1, 0, kEcx, 1 };
        constexpr FeatureBit kMonitor{ 1, 0, kEcx, 3 };
        constexpr FeatureBit kSsse3{ 1, 0, kEcx, 9 };
        constexpr FeatureBit kFma{ 1, 0, kEcx, 12 };
        constexpr FeatureBit kCx16{ 1, 0, kEcx, 13 };
        constexpr FeatureBit kSse41{ 1, 0, kEcx, 19 };
        constexpr FeatureBit kSse42{ 1, 0, kEcx, 20 };
        constexpr FeatureBit kMovbe{ 1, 0, kEcx, 22 };
        constexpr FeatureBit kPopcnt{ 1, 0, kEcx, 23 };
        constexpr FeatureBit kAes{ 1, 0, kEcx, 25 };
        constexpr FeatureBit kXsave{ 1, 0, kEcx, 26 };
        constexpr FeatureBit kAvx{ 1, 0, kEcx, 28 };
        constexpr FeatureBit kF16c{ 1, 0, kEcx, 29 };
        constexpr FeatureBit kRdrand{ 1, 0, kEcx, 30 };

        constexpr FeatureBit kFsgsbase{ 7, 0, kEbx, 0 };
        constexpr FeatureBit kSgx{ 7, 0, kEbx, 2 };
        constexpr FeatureBit kBmi1{ 7, 0, kEbx, 3 };
        constexpr FeatureBit kAvx2{ 7, 0, kEbx, 5 };
        constexpr FeatureBit kBmi2{ 7, 0, kEbx, 8 };
        constexpr FeatureBit kInvpcid{ 7, 0, kEbx, 10 };
        constexpr FeatureBit kRtm{ 7, 0, kEbx, 11 };
        constexpr FeatureBit kAvx512f{ 7, 0, kEbx, 16 };
        constexpr FeatureBit kAvx512dq{ 7, 0, kEbx, 17 };
        constexpr FeatureBit kRdseed{ 7, 0, kEbx, 18 };
        constexpr FeatureBit kAdx{ 7, 0, kEbx, 19 };
        constexpr FeatureBit kSmap{ 7, 0, kEbx, 20 };
        constexpr FeatureBit kAvx512ifma{ 7, 0, kEbx, 21 };
        constexpr FeatureBit kClflushopt{ 7, 0, kEbx, 23 };
        constexpr FeatureBit kClwb{ 7, 0, kEbx, 24 };
        constexpr FeatureBit kAvx512pf{ 7, 0, kEbx, 26 };
        constexpr FeatureBit kAvx512er{ 7, 0, kEbx, 27 };
        constexpr FeatureBit kAvx512cd{ 7, 0, kEbx, 28 };
        constexpr FeatureBit kSha{ 7, 0, kEbx, 29 };
        constexpr FeatureBit kAvx512bw{ 7, 0, kEbx, 30 };
        constexpr FeatureBit kAvx512vl{ 7, 0, kEbx, 31 };

        constexpr FeatureBit kPrefetchwt1{ 7, 0, kEcx, 0 };
        constexpr FeatureBit kAvx512vbmi{ 7, 0, kEcx, 1 };
        constexpr FeatureBit kPku{ 7, 0, kEcx, 3 };
        constexpr FeatureBit kWaitpkg{ 7, 0, kEcx, 5 };
        constexpr FeatureBit kAvx512vbmi2{ 7, 0, kEcx, 6 };
        constexpr FeatureBit kCetSs{ 7, 0, kEcx, 7 };
        constexpr FeatureBit kGfni{ 7, 0, kEcx, 8 };
        constexpr FeatureBit kVaes{ 7, 0, kEcx, 9 };
        constexpr FeatureBit kVpclmul{ 7, 0, kEcx, 10 };
        constexpr FeatureBit kAvx512vnni{ 7, 0, kEcx, 11 };
        constexpr FeatureBit kAvx512bitalg{ 7, 0, kEcx, 12 };
        constexpr FeatureBit kAvx512vpopcntdq{ 7, 0, kEcx, 14 };
        constexpr FeatureBit kRdpid{ 7, 0, kEcx, 22 };
        constexpr FeatureBit kKeylocker{ 7, 0, kEcx, 23 };
        constexpr FeatureBit kCldemote{ 7, 0, kEcx, 25 };
        constexpr FeatureBit kMovdiri{ 7, 0, kEcx, 27 };
        constexpr FeatureBit kMovdir64b{ 7, 0, kEcx, 28 };
        constexpr FeatureBit kEnqcmd{ 7, 0, kEcx, 29 };

        constexpr FeatureBit kAvx5124vnniw{ 7, 0, kEdx, 2 };
        constexpr FeatureBit kAvx5124fmaps{ 7, 0, kEdx, 3 };
        constexpr FeatureBit kUintr{ 7, 0, kEdx, 5 };
        constexpr FeatureBit kAvx512vp2intersect{ 7, 0, kEdx, 8 };
        constexpr FeatureBit kSerialize{ 7, 0, kEdx, 14 };
        constexpr FeatureBit kTsxldtrk{ 7, 0, kEdx, 16 };
        constexpr FeatureBit kPconfig{ 7, 0, kEdx, 18 };
        constexpr FeatureBit kAmxbf16{ 7, 0, kEdx, 22 };
        constexpr FeatureBit kAvx512fp16{ 7, 0, kEdx, 23 };
        constexpr FeatureBit kAmxtile{ 7, 0, kEdx, 24 };
        constexpr FeatureBit kAmxint8{ 7, 0, kEdx, 25 };

        constexpr FeatureBit kSha512{ 7, 1, kEax, 0 };
        constexpr FeatureBit kSm3{ 7, 1, kEax, 1 };
        constexpr FeatureBit kSm4{ 7, 1, kEax, 2 };
        constexpr FeatureBit kRaoint{ 7, 1, kEax, 3 };
        constexpr FeatureBit kAvxvnni{ 7, 1, kEax, 4 };
        constexpr FeatureBit kAvx512bf16{ 7, 1, kEax, 5 };
        constexpr FeatureBit kAmxfp16{ 7, 1, kEax, 21 };
        constexpr FeatureBit kHreset{ 7, 1, kEax, 22 };
        constexpr FeatureBit kAvxifma{ 7, 1, kEax, 23 };

        constexpr FeatureBit kAvxvnniint8{ 7, 1, kEdx, 4 };
        constexpr FeatureBit kAvxneconvert{ 7, 1, kEdx, 5 };
        constexpr FeatureBit kAvxvnniint16{ 7, 1, kEdx, 10 };

        constexpr FeatureBit kXsaveopt{ 0xD, 1, kEax, 0 };
        constexpr FeatureBit kXsavec{ 0xD, 1, kEax, 1 };
        constexpr FeatureBit kXsaves{ 0xD, 1, kEax, 3 };

        constexpr FeatureBit kLahf{ 0x80000001, 0, kEcx, 0 };
        constexpr FeatureBit kSvm{ 0x80000001, 0, kEcx, 2 };
        constexpr FeatureBit kLzcnt{ 0x80000001, 0, kEcx, 5 };
        constexpr FeatureBit kSse4a{ 0x80000001, 0, kEcx, 6 };
        constexpr FeatureBit kPrefetchw{ 0x80000001, 0, kEcx, 8 };
        constexpr FeatureBit kXop{ 0x80000001, 0, kEcx, 11 };
        constexpr FeatureBit kFma4{ 0x80000001, 0, kEcx, 16 };
        constexpr FeatureBit kTbm{ 0x80000001, 0, kEcx, 21 };
        constexpr FeatureBit kMonitorx{ 0x80000001, 0, kEcx, 29 };
        constexpr FeatureBit kRdtscp{ 0x80000001, 0, kEdx, 27 };
        constexpr FeatureBit k3dnow{ 0x80000001, 0, kEdx, 31 };

        constexpr FeatureBit kClzero{ 0x80000008, 0, kEbx, 0 };
        constexpr FeatureBit kRdpru{ 0x80000008, 0, kEbx, 4 };
        constexpr FeatureBit kMcommit{ 0x80000008, 0, kEbx, 8 };

        using FeatureList = std::array<FeatureBit, 3>;

        struct Requirements
        {
            FeatureList bits{};
            std::uint8_t count{};
        };

        constexpr Requirements req(std::initializer_list<FeatureBit> bits)
        {
            Requirements res{};
            for (const auto& bit : bits)
            {
                res.bits[res.count++] = bit;
            }
            return res;
        }

        Requirements getRequirements(const ZydisDecodedInstruction& instr)
        {
            switch (instr.meta.isa_set)
            {
                case ZYDIS_ISA_SET_X87:
                    return req({ kFpu });
                case ZYDIS_ISA_SET_CMOV:
                    return req({ kCmov });
                case ZYDIS_ISA_SET_FCMOV:
                case ZYDIS_ISA_SET_FCOMI:
                    return req({ kFpu, kCmov });
                case ZYDIS_ISA_SET_CLFSH:
                    return req({ kClfsh });
                case ZYDIS_ISA_SET_PENTIUMMMX:
                    return req({ kMmx });
                case ZYDIS_ISA_SET_FXSAVE:
                case ZYDIS_ISA_SET_FXSAVE64:
                    return req({ kFxsr });
                case ZYDIS_ISA_SET_SSE:
                case ZYDIS_ISA_SET_SSEMXCSR:
                case ZYDIS_ISA_SET_SSE_PREFETCH:
                    return req({ kSse });
                case ZYDIS_ISA_SET_SSE2:
                case ZYDIS_ISA_SET_SSE2MMX:
                    return req({ kSse2 });
                case ZYDIS_ISA_SET_SSE3:
                case ZYDIS_ISA_SET_SSE3X87:
                    return req({ kSse3 });
                case ZYDIS_ISA_SET_SSSE3:
                case ZYDIS_ISA_SET_SSSE3MMX:
                    return req({ kSsse3 });
                case ZYDIS_ISA_SET_SSE4:
                    return req({ kSse41 });
                case ZYDIS_ISA_SET_SSE42:
                    return req({ kSse42 });
                case ZYDIS_ISA_SET_SSE4A:
                    return req({ kSse4a });
                case ZYDIS_ISA_SET_POPCNT:
                    return req({ kPopcnt });
                case ZYDIS_ISA_SET_PCLMULQDQ:
                    return req({ kPclmul });
                case ZYDIS_ISA_SET_MONITOR:
                    return req({ kMonitor });
                case ZYDIS_ISA_SET_MONITORX:
                    return req({ kMonitorx });
                case ZYDIS_ISA_SET_FMA:
                    return req({ kFma, kAvx });
                case ZYDIS_ISA_SET_FMA4:
                    return req({ kFma4, kAvx });
                case ZYDIS_ISA_SET_XOP:
                    return req({ kXop, kAvx });
                case ZYDIS_ISA_SET_CMPXCHG16B:
                    return req({ kCx16 });
                case ZYDIS_ISA_SET_MOVBE:
                    return req({ kMovbe });
                case ZYDIS_ISA_SET_AES:
                    return req({ kAes });
                case ZYDIS_ISA_SET_AVXAES:
                    return req({ kAes, kAvx });
                case ZYDIS_ISA_SET_VAES:
                    return req({ kVaes, kAvx });
                case ZYDIS_ISA_SET_VPCLMULQDQ:
                    return req({ kVpclmul, kAvx });
                case ZYDIS_ISA_SET_XSAVE:
                    return req({ kXsave });
                case ZYDIS_ISA_SET_XSAVEOPT:
                    return req({ kXsave, kXsaveopt });
                case ZYDIS_ISA_SET_XSAVEC:
                    return req({ kXsave, kXsavec });
                case ZYDIS_ISA_SET_XSAVES:
                    return req({ kXsave, kXsaves });
                case ZYDIS_ISA_SET_AVX:
                    return req({ kAvx });
                case ZYDIS_ISA_SET_F16C:
                    return req({ kF16c, kAvx });
                case ZYDIS_ISA_SET_RDRAND:
                    return req({ kRdrand });
                case ZYDIS_ISA_SET_RDSEED:
                    return req({ kRdseed });
                case ZYDIS_ISA_SET_AVX2:
                case ZYDIS_ISA_SET_AVX2GATHER:
                    return req({ kAvx2 });
                case ZYDIS_ISA_SET_BMI1:
                    return req({ kBmi1 });
                case ZYDIS_ISA_SET_BMI2:
                    return req({ kBmi2 });
                case ZYDIS_ISA_SET_LZCNT:
                    return req({ kLzcnt });
                case ZYDIS_ISA_SET_ADOX_ADCX:
                    return req({ kAdx });
                case ZYDIS_ISA_SET_RDWRFSGS:
                    return req({ kFsgsbase });
                case ZYDIS_ISA_SET_SGX:
                    return req({ kSgx });
                case ZYDIS_ISA_SET_INVPCID:
                    return req({ kInvpcid });
                case ZYDIS_ISA_SET_RTM:
                    return req({ kRtm });
                case ZYDIS_ISA_SET_SMAP:
                    return req({ kSmap });
                case ZYDIS_ISA_SET_CLFLUSHOPT:
                    return req({ kClflushopt });
                case ZYDIS_ISA_SET_CLWB:
                    return req({ kClwb });
                case ZYDIS_ISA_SET_SHA:
                    return req({ kSha });
                case ZYDIS_ISA_SET_PREFETCHWT1:
                    return req({ kPrefetchwt1 });
                case ZYDIS_ISA_SET_PKU:
                    return req({ kPku });
                case ZYDIS_ISA_SET_WAITPKG:
                    return req({ kWaitpkg });
                case ZYDIS_ISA_SET_CET:
                    return req({ kCetSs });
                case ZYDIS_ISA_SET_GFNI:
                    return req({ kGfni });
                case ZYDIS_ISA_SET_AVX_GFNI:
                    return req({ kGfni, kAvx });
                case ZYDIS_ISA_SET_RDPID:
                    return req({ kRdpid });
                case ZYDIS_ISA_SET_KEYLOCKER:
                case ZYDIS_ISA_SET_KEYLOCKER_WIDE:
                    return req({ kKeylocker });
                case ZYDIS_ISA_SET_CLDEMOTE:
                    return req({ kCldemote });
                case ZYDIS_ISA_SET_MOVDIR:
                    return req({ instr.mnemonic == ZYDIS_MNEMONIC_MOVDIR64B ? kMovdir64b : kMovdiri });
                case ZYDIS_ISA_SET_ENQCMD:
                    return req({ kEnqcmd });
                case ZYDIS_ISA_SET_UINTR:
                    return req({ kUintr });
                case ZYDIS_ISA_SET_SERIALIZE:
                    return req({ kSerialize });
                case ZYDIS_ISA_SET_TSX_LDTRK:
                    return req({ kTsxldtrk });
                case ZYDIS_ISA_SET_PCONFIG:
                    return req({ kPconfig });
                case ZYDIS_ISA_SET_AMX_BF16:
                    return req({ kAmxtile, kAmxbf16 });
                case ZYDIS_ISA_SET_AMX_INT8:
                    return req({ kAmxtile, kAmxint8 });
                case ZYDIS_ISA_SET_AMX_FP16:
                    return req({ kAmxtile, kAmxfp16 });
                case ZYDIS_ISA_SET_AMX_TILE:
                    return req({ kAmxtile });
                case ZYDIS_ISA_SET_SHA512:
                    return req({ kSha512, kAvx });
                case ZYDIS_ISA_SET_SM3:
                    return req({ kSm3, kAvx });
                case ZYDIS_ISA_SET_SM4:
                    return req({ kSm4, kAvx });
                case ZYDIS_ISA_SET_RAO_INT:
                    return req({ kRaoint });
                case ZYDIS_ISA_SET_AVX_VNNI:
                    return req({ kAvxvnni, kAvx });
                case ZYDIS_ISA_SET_HRESET:
                    return req({ kHreset });
                case ZYDIS_ISA_SET_AVX_IFMA:
                    return req({ kAvxifma, kAvx });
                case ZYDIS_ISA_SET_AVX_VNNI_INT8:
                    return req({ kAvxvnniint8, kAvx });
                case ZYDIS_ISA_SET_AVX_NE_CONVERT:
                    return req({ kAvxneconvert, kAvx });
                case ZYDIS_ISA_SET_AVX_VNNI_INT16:
                    return req({ kAvxvnniint16, kAvx });
                case ZYDIS_ISA_SET_LAHF:
                    return req({ kLahf });
                case ZYDIS_ISA_SET_SVM:
                    return req({ kSvm });
                case ZYDIS_ISA_SET_TBM:
                    return req({ kTbm });
                case ZYDIS_ISA_SET_AMD3DNOW:
                    return req({ k3dnow });
                case ZYDIS_ISA_SET_RDTSCP:
                    return req({ kRdtscp });
                case ZYDIS_ISA_SET_CLZERO:
                    return req({ kClzero });
                case ZYDIS_ISA_SET_RDPRU:
                    return req({ kRdpru });
                case ZYDIS_ISA_SET_MCOMMIT:
                    return req({ kMcommit });

                case ZYDIS_ISA_SET_AVX512F_128:
                case ZYDIS_ISA_SET_AVX512F_256:
                    return req({ kAvx512f, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512F_128N:
                case ZYDIS_ISA_SET_AVX512F_512:
                case ZYDIS_ISA_SET_AVX512F_KOP:
                case ZYDIS_ISA_SET_AVX512F_SCALAR:
                    return req({ kAvx512f });
                case ZYDIS_ISA_SET_AVX512BW_128:
                case ZYDIS_ISA_SET_AVX512BW_256:
                    return req({ kAvx512bw, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512BW_128N:
                case ZYDIS_ISA_SET_AVX512BW_512:
                case ZYDIS_ISA_SET_AVX512BW_KOP:
                    return req({ kAvx512bw });
                case ZYDIS_ISA_SET_AVX512CD_128:
                case ZYDIS_ISA_SET_AVX512CD_256:
                    return req({ kAvx512cd, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512CD_512:
                    return req({ kAvx512cd });
                case ZYDIS_ISA_SET_AVX512DQ_128:
                case ZYDIS_ISA_SET_AVX512DQ_256:
                    return req({ kAvx512dq, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512DQ_128N:
                case ZYDIS_ISA_SET_AVX512DQ_512:
                case ZYDIS_ISA_SET_AVX512DQ_KOP:
                case ZYDIS_ISA_SET_AVX512DQ_SCALAR:
                    return req({ kAvx512dq });
                case ZYDIS_ISA_SET_AVX512ER_512:
                case ZYDIS_ISA_SET_AVX512ER_SCALAR:
                    return req({ kAvx512er });
                case ZYDIS_ISA_SET_AVX512PF_512:
                    return req({ kAvx512pf });
                case ZYDIS_ISA_SET_AVX512_4FMAPS_512:
                case ZYDIS_ISA_SET_AVX512_4FMAPS_SCALAR:
                    return req({ kAvx5124fmaps });
                case ZYDIS_ISA_SET_AVX512_4VNNIW_512:
                    return req({ kAvx5124vnniw });
                case ZYDIS_ISA_SET_AVX512_BF16_128:
                case ZYDIS_ISA_SET_AVX512_BF16_256:
                    return req({ kAvx512bf16, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_BF16_512:
                    return req({ kAvx512bf16 });
                case ZYDIS_ISA_SET_AVX512_BITALG_128:
                case ZYDIS_ISA_SET_AVX512_BITALG_256:
                    return req({ kAvx512bitalg, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_BITALG_512:
                    return req({ kAvx512bitalg });
                case ZYDIS_ISA_SET_AVX512_FP16_128:
                case ZYDIS_ISA_SET_AVX512_FP16_256:
                    return req({ kAvx512fp16, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_FP16_128N:
                case ZYDIS_ISA_SET_AVX512_FP16_512:
                case ZYDIS_ISA_SET_AVX512_FP16_SCALAR:
                    return req({ kAvx512fp16 });
                case ZYDIS_ISA_SET_AVX512_GFNI_128:
                case ZYDIS_ISA_SET_AVX512_GFNI_256:
                    return req({ kGfni, kAvx512f, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_GFNI_512:
                    return req({ kGfni, kAvx512f });
                case ZYDIS_ISA_SET_AVX512_IFMA_128:
                case ZYDIS_ISA_SET_AVX512_IFMA_256:
                    return req({ kAvx512ifma, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_IFMA_512:
                    return req({ kAvx512ifma });
                case ZYDIS_ISA_SET_AVX512_VAES_128:
                case ZYDIS_ISA_SET_AVX512_VAES_256:
                    return req({ kVaes, kAvx512f, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_VAES_512:
                    return req({ kVaes, kAvx512f });
                case ZYDIS_ISA_SET_AVX512_VBMI2_128:
                case ZYDIS_ISA_SET_AVX512_VBMI2_256:
                    return req({ kAvx512vbmi2, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_VBMI2_512:
                    return req({ kAvx512vbmi2 });
                case ZYDIS_ISA_SET_AVX512_VBMI_128:
                case ZYDIS_ISA_SET_AVX512_VBMI_256:
                    return req({ kAvx512vbmi, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_VBMI_512:
                    return req({ kAvx512vbmi });
                case ZYDIS_ISA_SET_AVX512_VNNI_128:
                case ZYDIS_ISA_SET_AVX512_VNNI_256:
                    return req({ kAvx512vnni, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_VNNI_512:
                    return req({ kAvx512vnni });
                case ZYDIS_ISA_SET_AVX512_VP2INTERSECT_128:
                case ZYDIS_ISA_SET_AVX512_VP2INTERSECT_256:
                    return req({ kAvx512vp2intersect, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_VP2INTERSECT_512:
                    return req({ kAvx512vp2intersect });
                case ZYDIS_ISA_SET_AVX512_VPCLMULQDQ_128:
                case ZYDIS_ISA_SET_AVX512_VPCLMULQDQ_256:
                    return req({ kVpclmul, kAvx512f, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_VPCLMULQDQ_512:
                    return req({ kVpclmul, kAvx512f });
                case ZYDIS_ISA_SET_AVX512_VPOPCNTDQ_128:
                case ZYDIS_ISA_SET_AVX512_VPOPCNTDQ_256:
                    return req({ kAvx512vpopcntdq, kAvx512vl });
                case ZYDIS_ISA_SET_AVX512_VPOPCNTDQ_512:
                    return req({ kAvx512vpopcntdq });
                default:
                    break;
            }

            switch (instr.mnemonic)
            {
                case ZYDIS_MNEMONIC_PREFETCHW:
                    return req({ kPrefetchw });
                default:
                    break;
            }

            return {};
        }

        bool hasFeature(const std::array<std::uint32_t, 4>& regs, const FeatureBit& feature)
        {
            return ((regs[feature.reg] >> feature.bit) & 1U) != 0;
        }

        template<typename TCpuid> bool checkRequirements(const Requirements& requirements, TCpuid&& query)
        {
            for (std::uint8_t i = 0; i < requirements.count; ++i)
            {
                const auto& feature = requirements.bits[i];
                if (!hasFeature(query(feature.leaf, feature.subleaf), feature))
                {
                    return false;
                }
            }
            return true;
        }

        enum : std::uint16_t
        {
            kR8 = 1U << 0,
            kH8 = 1U << 1,
            kR16 = 1U << 2,
            kR32 = 1U << 3,
            kR64 = 1U << 4,
            kM8 = 1U << 5,
            kM16 = 1U << 6,
            kM32 = 1U << 7,
            kM64 = 1U << 8,
            kRegs = kR8 | kH8 | kR16 | kR32 | kR64,
            kMems = kM8 | kM16 | kM32 | kM64,
            kOps = kRegs | kMems,
            kImm = 1U << 9,
            kCl = 1U << 10,
            kCounts = kImm | kCl,
            kAll = kOps | kCounts,
        };

        enum FlagIndex : std::uint8_t
        {
            fCF,
            fPF,
            fAF,
            fZF,
            fSF,
            fOF,
        };

        constexpr std::array<std::uint8_t, kFixupFlagCount> kFlagBits = { 0, 2, 4, 6, 7, 11 };

        struct FlagRule
        {
            ZydisMnemonic mnemonic{};
            FlagIndex flag{};
            FlagFormula formula{};
            std::uint16_t classes{ kAll };
        };

        using F = FlagFormula;

        constexpr FlagRule rule(ZydisMnemonic mnemonic, FlagIndex flag, FlagFormula formula, std::uint16_t classes = kAll)
        {
            return FlagRule{ mnemonic, flag, formula, classes };
        }

        template<std::size_t... N> constexpr auto concat(const std::array<FlagRule, N>&... parts)
        {
            std::array<FlagRule, (N + ...)> res{};
            auto it = res.begin();
            ((it = std::ranges::copy(parts, it).out), ...);
            return res;
        }

        constexpr std::array<FlagRule, 3> intelMul(ZydisMnemonic mnemonic)
        {
            return { rule(mnemonic, fPF, F::resultPF), rule(mnemonic, fAF, F::zero), rule(mnemonic, fSF, F::resultSF) };
        }

        constexpr std::array<FlagRule, 4> keepMul(ZydisMnemonic mnemonic)
        {
            return { rule(mnemonic, fPF, F::keep), rule(mnemonic, fAF, F::keep), rule(mnemonic, fZF, F::keep),
                     rule(mnemonic, fSF, F::keep) };
        }

        constexpr std::array<FlagRule, 5> bitScan(
            ZydisMnemonic mnemonic, FlagFormula cf, FlagFormula pf, FlagFormula af, FlagFormula sf, FlagFormula of)
        {
            return { rule(mnemonic, fCF, cf), rule(mnemonic, fPF, pf), rule(mnemonic, fAF, af), rule(mnemonic, fSF, sf),
                     rule(mnemonic, fOF, of) };
        }

        constexpr std::array<FlagRule, 12> bmi(FlagFormula pf, FlagFormula bextrAf)
        {
            return {
                rule(ZYDIS_MNEMONIC_ANDN, fPF, pf),   rule(ZYDIS_MNEMONIC_ANDN, fAF, F::zero),
                rule(ZYDIS_MNEMONIC_BLSI, fPF, pf),   rule(ZYDIS_MNEMONIC_BLSI, fAF, F::zero),
                rule(ZYDIS_MNEMONIC_BLSR, fPF, pf),   rule(ZYDIS_MNEMONIC_BLSR, fAF, F::zero),
                rule(ZYDIS_MNEMONIC_BLSMSK, fPF, pf), rule(ZYDIS_MNEMONIC_BLSMSK, fAF, F::zero),
                rule(ZYDIS_MNEMONIC_BZHI, fPF, pf),   rule(ZYDIS_MNEMONIC_BZHI, fAF, F::zero),
                rule(ZYDIS_MNEMONIC_BEXTR, fPF, pf),  rule(ZYDIS_MNEMONIC_BEXTR, fAF, bextrAf),
            };
        }

        constexpr std::array<FlagRule, 8> bitCount(FlagFormula of)
        {
            return {
                rule(ZYDIS_MNEMONIC_LZCNT, fOF, of),      rule(ZYDIS_MNEMONIC_LZCNT, fPF, F::zero),
                rule(ZYDIS_MNEMONIC_LZCNT, fAF, F::zero), rule(ZYDIS_MNEMONIC_LZCNT, fSF, F::zero),
                rule(ZYDIS_MNEMONIC_TZCNT, fOF, of),      rule(ZYDIS_MNEMONIC_TZCNT, fPF, F::zero),
                rule(ZYDIS_MNEMONIC_TZCNT, fAF, F::zero), rule(ZYDIS_MNEMONIC_TZCNT, fSF, F::zero),
            };
        }

        constexpr std::array<FlagRule, 6> intelShiftAf()
        {
            return {
                rule(ZYDIS_MNEMONIC_SHL, fAF, F::zero),  rule(ZYDIS_MNEMONIC_SHR, fAF, F::zero),
                rule(ZYDIS_MNEMONIC_SAR, fAF, F::zero),  rule(ZYDIS_MNEMONIC_SHLD, fAF, F::zero),
                rule(ZYDIS_MNEMONIC_SHRD, fAF, F::zero), rule(ZYDIS_MNEMONIC_SAR, fOF, F::zero),
            };
        }

        constexpr std::array<FlagRule, 15> amdShifts()
        {
            return {
                rule(ZYDIS_MNEMONIC_SHL, fAF, F::one),
                rule(ZYDIS_MNEMONIC_SHR, fAF, F::one),
                rule(ZYDIS_MNEMONIC_SHLD, fAF, F::one),
                rule(ZYDIS_MNEMONIC_SHRD, fAF, F::one),
                rule(ZYDIS_MNEMONIC_SAR, fOF, F::zero),
                rule(ZYDIS_MNEMONIC_SHL, fOF, F::lastStep),
                rule(ZYDIS_MNEMONIC_SHR, fOF, F::lastStep),
                rule(ZYDIS_MNEMONIC_ROL, fOF, F::lastStep),
                rule(ZYDIS_MNEMONIC_ROR, fOF, F::lastStep),
                rule(ZYDIS_MNEMONIC_RCL, fOF, F::lastStep),
                rule(ZYDIS_MNEMONIC_RCR, fOF, F::lastStep),
                rule(ZYDIS_MNEMONIC_SHRD, fOF, F::lastStep),
                rule(ZYDIS_MNEMONIC_SHLD, fOF, F::keep, kR32 | kR64 | kCl),
                rule(ZYDIS_MNEMONIC_SHLD, fOF, F::lastStep, kR32 | kR64 | kImm),
                rule(ZYDIS_MNEMONIC_SHLD, fOF, F::native),
            };
        }

        constexpr auto kRulesIntelNehalem = concat(
            keepMul(ZYDIS_MNEMONIC_MUL), keepMul(ZYDIS_MNEMONIC_IMUL),
            bitScan(ZYDIS_MNEMONIC_BSF, F::keep, F::keep, F::keep, F::keep, F::keep),
            bitScan(ZYDIS_MNEMONIC_BSR, F::keep, F::keep, F::keep, F::keep, F::keep),
            std::to_array<FlagRule>({
                rule(ZYDIS_MNEMONIC_SHL, fAF, F::keep),
                rule(ZYDIS_MNEMONIC_SHR, fAF, F::keep),
                rule(ZYDIS_MNEMONIC_SAR, fAF, F::keep),
                rule(ZYDIS_MNEMONIC_SHLD, fAF, F::keep),
                rule(ZYDIS_MNEMONIC_SHRD, fAF, F::keep),
                rule(ZYDIS_MNEMONIC_SHL, fOF, F::keep),
                rule(ZYDIS_MNEMONIC_SHR, fOF, F::keep),
                rule(ZYDIS_MNEMONIC_SAR, fOF, F::keep),
                rule(ZYDIS_MNEMONIC_ROL, fOF, F::keep),
                rule(ZYDIS_MNEMONIC_ROR, fOF, F::keep),
                rule(ZYDIS_MNEMONIC_RCL, fOF, F::resultSF, kH8 | kCl),
                rule(ZYDIS_MNEMONIC_RCL, fOF, F::keep),
                rule(ZYDIS_MNEMONIC_RCR, fOF, F::keep),
                rule(ZYDIS_MNEMONIC_SHLD, fOF, F::keep),
                rule(ZYDIS_MNEMONIC_SHRD, fOF, F::keep),
            }));

        constexpr auto kRulesIntelHaswell = concat(
            intelMul(ZYDIS_MNEMONIC_MUL), intelMul(ZYDIS_MNEMONIC_IMUL),
            std::to_array<FlagRule>({
                rule(ZYDIS_MNEMONIC_MUL, fZF, F::zero),
                rule(ZYDIS_MNEMONIC_IMUL, fZF, F::zero),
            }),
            bitScan(ZYDIS_MNEMONIC_BSF, F::zero, F::bitScanPF, F::zero, F::zero, F::zero),
            bitScan(ZYDIS_MNEMONIC_BSR, F::zero, F::resultPF, F::zero, F::zero, F::zero), bmi(F::zero, F::zero),
            bitCount(F::zero), intelShiftAf(),
            std::to_array<FlagRule>({
                rule(ZYDIS_MNEMONIC_SHL, fOF, F::asIfOne),
                rule(ZYDIS_MNEMONIC_SHR, fOF, F::asIfOne),
                rule(ZYDIS_MNEMONIC_ROL, fOF, F::keep, kOps | kImm),
                rule(ZYDIS_MNEMONIC_ROL, fOF, F::asIfOne, kOps | kCl),
                rule(ZYDIS_MNEMONIC_ROR, fOF, F::keep, kOps | kImm),
                rule(ZYDIS_MNEMONIC_ROR, fOF, F::asIfOne, kOps | kCl),
                rule(ZYDIS_MNEMONIC_RCL, fOF, F::asIfOne),
                rule(ZYDIS_MNEMONIC_RCR, fOF, F::asIfOne),
                rule(ZYDIS_MNEMONIC_SHLD, fOF, F::asIfOne),
                rule(ZYDIS_MNEMONIC_SHRD, fOF, F::asIfOne),
            }));

        constexpr auto kRulesIntelGracemont = concat(
            intelMul(ZYDIS_MNEMONIC_MUL), intelMul(ZYDIS_MNEMONIC_IMUL),
            std::to_array<FlagRule>({
                rule(ZYDIS_MNEMONIC_MUL, fZF, F::resultZF),
                rule(ZYDIS_MNEMONIC_IMUL, fZF, F::resultZF),
            }),
            bitScan(ZYDIS_MNEMONIC_BSF, F::zero, F::resultPF, F::zero, F::zero, F::zero),
            bitScan(ZYDIS_MNEMONIC_BSR, F::zero, F::resultPF, F::zero, F::zero, F::zero), bmi(F::zero, F::zero),
            bitCount(F::zero), intelShiftAf(),
            std::to_array<FlagRule>({
                rule(ZYDIS_MNEMONIC_SHL, fOF, F::lastStep),
                rule(ZYDIS_MNEMONIC_SHR, fOF, F::lastStep),
                rule(ZYDIS_MNEMONIC_ROL, fOF, F::asIfOne, kOps | kCl),
                rule(ZYDIS_MNEMONIC_ROL, fOF, F::native),
                rule(ZYDIS_MNEMONIC_ROR, fOF, F::asIfOne, kOps | kCl),
                rule(ZYDIS_MNEMONIC_ROR, fOF, F::native),
                rule(ZYDIS_MNEMONIC_RCL, fOF, F::lastStep, kR8 | kH8 | kR64 | kCl),
                rule(ZYDIS_MNEMONIC_RCL, fOF, F::asIfOne),
                rule(ZYDIS_MNEMONIC_RCR, fOF, F::asIfOne),
                rule(ZYDIS_MNEMONIC_SHLD, fOF, F::lastStep),
                rule(ZYDIS_MNEMONIC_SHRD, fOF, F::lastStep),
            }));

        constexpr auto kRulesIntelPantherLake = concat(
            intelMul(ZYDIS_MNEMONIC_MUL), intelMul(ZYDIS_MNEMONIC_IMUL),
            std::to_array<FlagRule>({
                rule(ZYDIS_MNEMONIC_MUL, fZF, F::resultZF, kMems | kCounts),
                rule(ZYDIS_MNEMONIC_MUL, fZF, F::native),
                rule(ZYDIS_MNEMONIC_IMUL, fZF, F::resultZF, kM16 | kM32 | kM64 | kCounts),
                rule(ZYDIS_MNEMONIC_IMUL, fZF, F::native),
            }),
            bitScan(ZYDIS_MNEMONIC_BSF, F::zero, F::bitScanPF, F::zero, F::zero, F::zero),
            bitScan(ZYDIS_MNEMONIC_BSR, F::zero, F::resultPF, F::zero, F::zero, F::zero), bmi(F::zero, F::zero),
            bitCount(F::zero), intelShiftAf(),
            std::to_array<FlagRule>({
                rule(ZYDIS_MNEMONIC_SHL, fOF, F::zero, kOps | kImm),
                rule(ZYDIS_MNEMONIC_SHL, fOF, F::native),
                rule(ZYDIS_MNEMONIC_SHR, fOF, F::zero, kMems | kH8 | kCl),
                rule(ZYDIS_MNEMONIC_SHR, fOF, F::native),
                rule(ZYDIS_MNEMONIC_ROL, fOF, F::zero, kOps | kCl),
                rule(ZYDIS_MNEMONIC_ROL, fOF, F::native),
                rule(ZYDIS_MNEMONIC_ROR, fOF, F::zero, kOps | kCl),
                rule(ZYDIS_MNEMONIC_ROR, fOF, F::native),
                rule(ZYDIS_MNEMONIC_RCL, fOF, F::lastStep),
                rule(ZYDIS_MNEMONIC_RCR, fOF, F::asIfOne, kH8 | kR16 | kR32 | kR64 | kCl),
                rule(ZYDIS_MNEMONIC_RCR, fOF, F::asIfOne, kR32 | kImm),
                rule(ZYDIS_MNEMONIC_RCR, fOF, F::zero, kMems | kCl),
                rule(ZYDIS_MNEMONIC_RCR, fOF, F::native),
                rule(ZYDIS_MNEMONIC_SHLD, fOF, F::zero, kOps | kCl),
                rule(ZYDIS_MNEMONIC_SHLD, fOF, F::zero, kR32 | kImm),
                rule(ZYDIS_MNEMONIC_SHLD, fOF, F::lastStep, kM16 | kM64 | kImm),
                rule(ZYDIS_MNEMONIC_SHLD, fOF, F::asIfOne, kM32 | kImm),
                rule(ZYDIS_MNEMONIC_SHLD, fOF, F::native),
                rule(ZYDIS_MNEMONIC_SHRD, fOF, F::zero, kOps | kCl),
                rule(ZYDIS_MNEMONIC_SHRD, fOF, F::zero, kM32 | kImm),
                rule(ZYDIS_MNEMONIC_SHRD, fOF, F::lastStep, kM16 | kM64 | kR32 | kImm),
                rule(ZYDIS_MNEMONIC_SHRD, fOF, F::native),
            }));

        constexpr auto kRulesAmdZen1 = concat(
            keepMul(ZYDIS_MNEMONIC_MUL), keepMul(ZYDIS_MNEMONIC_IMUL),
            bitScan(ZYDIS_MNEMONIC_BSF, F::keep, F::keep, F::keep, F::keep, F::keep),
            bitScan(ZYDIS_MNEMONIC_BSR, F::keep, F::keep, F::keep, F::keep, F::keep), bmi(F::resultPF, F::one),
            bitCount(F::keep), std::to_array<FlagRule>({ rule(ZYDIS_MNEMONIC_SAR, fAF, F::one) }), amdShifts());

        constexpr auto kRulesAmdZen4 = concat(
            keepMul(ZYDIS_MNEMONIC_MUL), keepMul(ZYDIS_MNEMONIC_IMUL),
            bitScan(ZYDIS_MNEMONIC_BSF, F::zero, F::resultPF, F::zero, F::zero, F::zero),
            bitScan(ZYDIS_MNEMONIC_BSR, F::zero, F::resultPF, F::zero, F::zero, F::zero), bmi(F::resultPF, F::one),
            bitCount(F::keep), std::to_array<FlagRule>({ rule(ZYDIS_MNEMONIC_SAR, fAF, F::keep) }), amdShifts());

        std::span<const FlagRule> getRules(CpuModel model)
        {
            switch (model)
            {
                case CpuModel::intelNehalem:
                    return kRulesIntelNehalem;
                case CpuModel::intelHaswell:
                    return kRulesIntelHaswell;
                case CpuModel::intelGracemont:
                    return kRulesIntelGracemont;
                case CpuModel::intelPantherLake:
                    return kRulesIntelPantherLake;
                case CpuModel::amdZen1:
                    return kRulesAmdZen1;
                case CpuModel::amdZen4:
                    return kRulesAmdZen4;
                default:
                    break;
            }
            return {};
        }

        std::uint16_t getOperandClass(const ZydisDecodedOperand& op)
        {
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                switch (op.size)
                {
                    case 8:
                        return kM8;
                    case 16:
                        return kM16;
                    case 32:
                        return kM32;
                    default:
                        return kM64;
                }
            }

            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER)
            {
                if (isGp8Hi(op.reg.value))
                {
                    return kH8;
                }

                switch (op.size)
                {
                    case 8:
                        return kR8;
                    case 16:
                        return kR16;
                    case 32:
                        return kR32;
                    default:
                        return kR64;
                }
            }

            return 0;
        }

        FixupOperand toFixupOperand(const ZydisDecodedOperand& op)
        {
            FixupOperand res{};
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                res.isMemory = true;
                res.base = op.mem.base;
                res.index = op.mem.index;
                res.scale = op.mem.scale;
                res.disp = op.mem.disp.value;
            }
            else if (op.type == ZYDIS_OPERAND_TYPE_REGISTER)
            {
                res.reg = op.reg.value;
            }
            return res;
        }

        ZydisRegister getAccumulator(std::uint8_t size)
        {
            switch (size)
            {
                case 8:
                    return ZYDIS_REGISTER_AL;
                case 16:
                    return ZYDIS_REGISTER_AX;
                case 32:
                    return ZYDIS_REGISTER_EAX;
                default:
                    return ZYDIS_REGISTER_RAX;
            }
        }

        bool isShift(ZydisMnemonic mnemonic)
        {
            switch (mnemonic)
            {
                case ZYDIS_MNEMONIC_SHL:
                case ZYDIS_MNEMONIC_SHR:
                case ZYDIS_MNEMONIC_SAR:
                case ZYDIS_MNEMONIC_ROL:
                case ZYDIS_MNEMONIC_ROR:
                case ZYDIS_MNEMONIC_RCL:
                case ZYDIS_MNEMONIC_RCR:
                case ZYDIS_MNEMONIC_SHLD:
                case ZYDIS_MNEMONIC_SHRD:
                    return true;
                default:
                    break;
            }
            return false;
        }

        struct FixupLayout
        {
            bool valid{};
            std::uint16_t opClass{};
            std::uint16_t countClass{};
            FlagFixup fixup{};
        };

        FixupLayout getLayout(const ZydisDecodedInstruction& instr, const ZydisDecodedOperand* operands)
        {
            FixupLayout layout{};
            auto& fixup = layout.fixup;
            fixup.mnemonic = instr.mnemonic;
            fixup.size = instr.operand_width;
            fixup.addressWidth = instr.address_width;

            const auto visible = instr.operand_count_visible;

            switch (instr.mnemonic)
            {
                case ZYDIS_MNEMONIC_MUL:
                case ZYDIS_MNEMONIC_IMUL:
                {
                    if (visible == 0)
                    {
                        return layout;
                    }

                    layout.opClass = getOperandClass(operands[0]);
                    if (visible == 1)
                    {
                        fixup.value.reg = getAccumulator(fixup.size);
                    }
                    else
                    {
                        fixup.value = toFixupOperand(operands[0]);
                    }
                    break;
                }
                case ZYDIS_MNEMONIC_BSF:
                case ZYDIS_MNEMONIC_BSR:
                case ZYDIS_MNEMONIC_LZCNT:
                case ZYDIS_MNEMONIC_TZCNT:
                {
                    if (visible < 2)
                    {
                        return layout;
                    }

                    layout.opClass = getOperandClass(operands[1]);
                    fixup.value = toFixupOperand(operands[0]);
                    fixup.source = toFixupOperand(operands[1]);
                    break;
                }
                case ZYDIS_MNEMONIC_SHLD:
                case ZYDIS_MNEMONIC_SHRD:
                {
                    if (visible < 3)
                    {
                        return layout;
                    }

                    layout.opClass = getOperandClass(operands[0]);
                    fixup.value = toFixupOperand(operands[0]);
                    fixup.source = toFixupOperand(operands[1]);
                    fixup.hasCount = true;
                    if (operands[2].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                    {
                        fixup.countImm = static_cast<std::uint8_t>(operands[2].imm.value.u);
                        layout.countClass = kImm;
                    }
                    else
                    {
                        fixup.countIsCl = true;
                        layout.countClass = kCl;
                    }
                    break;
                }
                default:
                {
                    if (visible == 0)
                    {
                        return layout;
                    }

                    layout.opClass = getOperandClass(operands[0]);
                    fixup.value = toFixupOperand(operands[0]);

                    if (isShift(instr.mnemonic))
                    {
                        if (visible < 2)
                        {
                            return layout;
                        }

                        fixup.hasCount = true;
                        if (operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
                        {
                            fixup.countImm = static_cast<std::uint8_t>(operands[1].imm.value.u);
                            layout.countClass = kImm;
                        }
                        else
                        {
                            fixup.countIsCl = true;
                            layout.countClass = kCl;
                        }
                    }
                    break;
                }
            }

            layout.valid = layout.opClass != 0;
            return layout;
        }

        const FlagRule* findRule(std::span<const FlagRule> rules, const FixupLayout& layout, FlagIndex flag)
        {
            for (const auto& rule : rules)
            {
                if (rule.mnemonic != layout.fixup.mnemonic || rule.flag != flag)
                {
                    continue;
                }

                if ((rule.classes & layout.opClass) == 0)
                {
                    continue;
                }

                if (layout.fixup.hasCount && (rule.classes & layout.countClass) == 0)
                {
                    continue;
                }

                return &rule;
            }
            return nullptr;
        }

        std::uint64_t sizeMask(std::uint8_t size)
        {
            return size >= 64 ? ~std::uint64_t{} : (std::uint64_t{ 1 } << size) - 1;
        }

        std::uint64_t readGpr(const ThreadContext& ctx, ZydisRegister reg)
        {
            const auto info = getContextRegInfo(ctx.cpuState->mode, reg);
            std::uint64_t value{};
            std::memcpy(&value, reinterpret_cast<const std::byte*>(&ctx) + info.offset, info.bitSize / 8);
            return value;
        }

        std::uint64_t getOperandAddress(const ThreadContext& ctx, const FixupOperand& op, std::uint8_t addressWidth)
        {
            auto address = static_cast<std::uint64_t>(op.disp);
            if (op.base != ZYDIS_REGISTER_NONE)
            {
                address += readGpr(ctx, op.base);
            }
            if (op.index != ZYDIS_REGISTER_NONE)
            {
                address += readGpr(ctx, op.index) * op.scale;
            }
            return address & sizeMask(addressWidth);
        }

        bool readOperand(
            CPUState* state, const ThreadContext& ctx, const FixupOperand& op, std::uint8_t size, std::uint8_t addressWidth,
            std::uint64_t& value)
        {
            value = 0;
            if (op.isMemory)
            {
                const auto address = getOperandAddress(ctx, op, addressWidth);
                return memory::readMemory(state, ctx.tid, address, &value, size / 8, MemoryProtection::none)
                    == StatusCode::success;
            }

            if (op.reg != ZYDIS_REGISTER_NONE)
            {
                value = readGpr(ctx, op.reg) & sizeMask(size);
            }
            return true;
        }

        std::uint64_t bitOf(std::uint64_t value, std::uint32_t bit)
        {
            return (value >> bit) & 1U;
        }

        std::uint64_t parity(std::uint64_t value)
        {
            return (std::popcount(static_cast<std::uint8_t>(value)) & 1) == 0 ? 1 : 0;
        }

        std::uint64_t evalAsIfOne(const FlagFixup& fixup, const FlagSnapshot& snapshot, std::uint32_t msb)
        {
            const auto o = snapshot.valueBefore;
            switch (fixup.mnemonic)
            {
                case ZYDIS_MNEMONIC_SHL:
                case ZYDIS_MNEMONIC_ROL:
                case ZYDIS_MNEMONIC_RCL:
                case ZYDIS_MNEMONIC_SHLD:
                    return bitOf(o, msb) ^ bitOf(o, msb - 1);
                case ZYDIS_MNEMONIC_SHR:
                    return bitOf(o, msb);
                case ZYDIS_MNEMONIC_ROR:
                    return bitOf(o, msb) ^ bitOf(o, 0);
                case ZYDIS_MNEMONIC_RCR:
                    return bitOf(o, msb) ^ bitOf(snapshot.flagsIn, 0);
                case ZYDIS_MNEMONIC_SHRD:
                    return bitOf(o, msb) ^ bitOf(snapshot.source, 0);
                default:
                    break;
            }
            return 0;
        }

        std::uint64_t evalLastStep(const FlagFixup& fixup, std::uint64_t result, std::uint64_t flagsOut, std::uint32_t msb)
        {
            switch (fixup.mnemonic)
            {
                case ZYDIS_MNEMONIC_SHL:
                case ZYDIS_MNEMONIC_ROL:
                case ZYDIS_MNEMONIC_RCL:
                case ZYDIS_MNEMONIC_SHLD:
                    return bitOf(result, msb) ^ bitOf(flagsOut, 0);
                case ZYDIS_MNEMONIC_ROR:
                case ZYDIS_MNEMONIC_RCR:
                case ZYDIS_MNEMONIC_SHRD:
                    return bitOf(result, msb) ^ bitOf(result, msb - 1);
                default:
                    break;
            }
            return 0;
        }

        void writeOperand(
            CPUState* state, ThreadContext& ctx, const FixupOperand& op, std::uint8_t size, std::uint8_t addressWidth,
            std::uint64_t value)
        {
            if (op.isMemory)
            {
                const auto address = getOperandAddress(ctx, op, addressWidth);
                memory::writeMemory(state, ctx.tid, address, &value, size / 8, MemoryProtection::none);
                return;
            }

            const auto info = getContextRegInfo(ctx.cpuState->mode, op.reg);
            std::memcpy(reinterpret_cast<std::byte*>(&ctx) + info.offset, &value, size / 8);
        }

        void applyWrappedDoubleShift16(
            CPUState* state, ThreadContext& ctx, const FlagFixup& fixup, const FlagSnapshot& snapshot)
        {
            const auto count = snapshot.count & 15U;
            const auto dst = snapshot.valueBefore & 0xFFFF;
            const auto src = snapshot.source & 0xFFFF;

            std::uint64_t result{};
            std::uint64_t overflow{};
            if (fixup.mnemonic == ZYDIS_MNEMONIC_SHLD)
            {
                result = ((dst << count) | (src >> (16 - count))) & 0xFFFF;
            }
            else
            {
                result = ((dst >> count) | (src << (16 - count))) & 0xFFFF;
                overflow = bitOf(result, 15) ^ bitOf(result, 14);
            }

            writeOperand(state, ctx, fixup.value, fixup.size, fixup.addressWidth, result);

            const std::array<std::uint64_t, kFixupFlagCount> values = {
                0, parity(result), 1, result == 0 ? 1U : 0U, bitOf(result, 15), overflow,
            };

            auto flags = ctx.flags;
            for (std::size_t i = 0; i < kFixupFlagCount; ++i)
            {
                const auto flagBit = kFlagBits[i];
                flags = (flags & ~(std::uint64_t{ 1 } << flagBit)) | (values[i] << flagBit);
            }
            ctx.flags = flags;
        }

    } // namespace

    bool isValidModel(CpuModel model)
    {
        return model >= CpuModel::host && model <= CpuModel::amdZen4;
    }

    std::array<std::uint32_t, 4> cpuid(CpuModel model, std::uint32_t leaf, std::uint32_t subleaf)
    {
        if (model == CpuModel::host)
        {
            return platform::hostCpuid(leaf, subleaf);
        }

        const auto& table = kCpuidTables[static_cast<std::size_t>(model) - 1];

        const auto findEntry = [&](std::uint32_t value) -> const CpuidEntry* {
            const CpuidEntry* anyEntry = nullptr;
            for (const auto& entry : table.entries)
            {
                if (entry.leaf != value)
                {
                    continue;
                }
                if (entry.anySubleaf)
                {
                    anyEntry = &entry;
                }
                else if (entry.subleaf == subleaf)
                {
                    return &entry;
                }
            }
            return anyEntry;
        };

        if (const auto* entry = findEntry(leaf))
        {
            return entry->regs;
        }

        const bool inRange = leaf <= table.maxBasic || (leaf >= 0x80000000U && leaf <= table.maxExtended);
        if (!inRange)
        {
            if (table.outOfRange == CpuidOutOfRange::zero)
            {
                return {};
            }

            leaf = table.maxBasic;
            if (const auto* entry = findEntry(leaf))
            {
                return entry->regs;
            }
        }

        std::array<std::uint32_t, 4> regs{};
        if (leaf == 0xB || leaf == 0x1F)
        {
            regs[2] = subleaf & 0xFF;
        }
        return regs;
    }

    StatusCode ZYEMU_FASTCALL cpuidHandler(ThreadContext& ctx)
    {
        const auto leaf = static_cast<std::uint32_t>(readGpr(ctx, ZYDIS_REGISTER_EAX));
        const auto subleaf = static_cast<std::uint32_t>(readGpr(ctx, ZYDIS_REGISTER_ECX));

        const auto regs = cpuid(ctx.cpuState->cpuModel, leaf, subleaf);

        constexpr std::array<ZydisRegister, 4> kRegs = { ZYDIS_REGISTER_EAX, ZYDIS_REGISTER_EBX, ZYDIS_REGISTER_ECX,
                                                         ZYDIS_REGISTER_EDX };
        for (std::size_t i = 0; i < kRegs.size(); ++i)
        {
            const auto largest = ZydisRegisterGetLargestEnclosing(ctx.cpuState->mode, kRegs[i]);
            const auto info = getContextRegInfo(ctx.cpuState->mode, largest);
            const std::uint64_t value = regs[i];
            std::memcpy(reinterpret_cast<std::byte*>(&ctx) + info.offset, &value, info.bitSize / 8);
        }

        return StatusCode::success;
    }

    bool isSupported(CpuModel model, const ZydisDecodedInstruction& instr)
    {
        if (model == CpuModel::host)
        {
            return true;
        }

        return checkRequirements(
            getRequirements(instr), [&](std::uint32_t leaf, std::uint32_t subleaf) { return cpuid(model, leaf, subleaf); });
    }

    bool isSupportedByHost(const ZydisDecodedInstruction& instr)
    {
        return checkRequirements(getRequirements(instr), [](std::uint32_t leaf, std::uint32_t subleaf) {
            return platform::hostCpuid(leaf, subleaf);
        });
    }

    std::size_t getLegacyBitScanBytes(
        CpuModel model, const ZydisDecodedInstruction& instr, std::span<const std::uint8_t> bytes,
        std::span<std::uint8_t, 15> out)
    {
        if (model == CpuModel::host)
        {
            return 0;
        }

        if (instr.mnemonic != ZYDIS_MNEMONIC_TZCNT && instr.mnemonic != ZYDIS_MNEMONIC_LZCNT)
        {
            return 0;
        }

        if (isSupported(model, instr))
        {
            return 0;
        }

        for (std::size_t i = 0; i < instr.raw.prefix_count && i < bytes.size(); ++i)
        {
            if (instr.raw.prefixes[i].value != 0xF3)
            {
                continue;
            }

            std::size_t length = 0;
            for (std::size_t j = 0; j < bytes.size(); ++j)
            {
                if (j != i)
                {
                    out[length++] = bytes[j];
                }
            }
            return length;
        }

        return 0;
    }

    bool buildFlagFixup(
        CpuModel model, const ZydisDecodedInstruction& instr, const ZydisDecodedOperand* operands, FlagFixup& fixup)
    {
        const auto rules = getRules(model);
        if (rules.empty())
        {
            return false;
        }

        if (std::ranges::none_of(rules, [&](const FlagRule& rule) { return rule.mnemonic == instr.mnemonic; }))
        {
            return false;
        }

        auto layout = getLayout(instr, operands);
        if (!layout.valid)
        {
            return false;
        }

        bool any = false;
        for (std::size_t i = 0; i < kFixupFlagCount; ++i)
        {
            const auto* rule = findRule(rules, layout, static_cast<FlagIndex>(i));
            layout.fixup.formulas[i] = rule != nullptr ? rule->formula : FlagFormula::native;
            any |= layout.fixup.formulas[i] != FlagFormula::native;
        }

        const bool isAmd = model == CpuModel::amdZen1 || model == CpuModel::amdZen4;
        static_assert(static_cast<std::size_t>(CpuModel::amdZen4) == kModelCount);
        const bool isDoubleShift = instr.mnemonic == ZYDIS_MNEMONIC_SHLD || instr.mnemonic == ZYDIS_MNEMONIC_SHRD;
        if (isAmd && isDoubleShift && layout.fixup.size == 16)
        {
            layout.fixup.wrapDoubleShift16 = true;
            any = true;
        }

        if (!any)
        {
            return false;
        }

        fixup = layout.fixup;
        return true;
    }

    std::uint32_t getFixupFlagMask(const FlagFixup& fixup)
    {
        std::uint32_t mask{};
        for (std::size_t i = 0; i < kFixupFlagCount; ++i)
        {
            if (fixup.formulas[i] != FlagFormula::native)
            {
                mask |= 1U << kFlagBits[i];
            }
        }
        return mask;
    }

    FlagSnapshot captureFlags(CPUState* state, const ThreadContext& ctx, const FlagFixup& fixup)
    {
        FlagSnapshot snapshot{};
        snapshot.flagsIn = ctx.flags;

        if (fixup.hasCount)
        {
            const auto rawCount = fixup.countIsCl ? static_cast<std::uint32_t>(readGpr(ctx, ZYDIS_REGISTER_CL))
                                                  : fixup.countImm;
            snapshot.count = rawCount & (fixup.size == 64 ? 0x3FU : 0x1FU);
        }

        if (!readOperand(state, ctx, fixup.value, fixup.size, fixup.addressWidth, snapshot.valueBefore))
        {
            return snapshot;
        }

        if (!readOperand(state, ctx, fixup.source, fixup.size, fixup.addressWidth, snapshot.source))
        {
            return snapshot;
        }

        snapshot.valid = true;
        return snapshot;
    }

    void applyFlags(CPUState* state, ThreadContext& ctx, const FlagFixup& fixup, const FlagSnapshot& snapshot)
    {
        if (!snapshot.valid || (fixup.hasCount && snapshot.count == 0))
        {
            return;
        }

        std::uint64_t result{};
        if (!readOperand(state, ctx, fixup.value, fixup.size, fixup.addressWidth, result))
        {
            return;
        }

        const auto mask = sizeMask(fixup.size);
        result &= mask;

        const auto msb = static_cast<std::uint32_t>(fixup.size - 1);

        if (fixup.wrapDoubleShift16 && snapshot.count > 16)
        {
            applyWrappedDoubleShift16(state, ctx, fixup, snapshot);
            return;
        }

        const auto flagsOut = ctx.flags;
        auto flags = flagsOut;

        for (std::size_t i = 0; i < kFixupFlagCount; ++i)
        {
            const auto formula = fixup.formulas[i];
            if (formula == FlagFormula::native)
            {
                continue;
            }

            if (i == fOF && fixup.hasCount && snapshot.count < 2)
            {
                continue;
            }

            const auto flagBit = kFlagBits[i];
            std::uint64_t value{};
            switch (formula)
            {
                case FlagFormula::keep:
                    value = bitOf(snapshot.flagsIn, flagBit);
                    break;
                case FlagFormula::zero:
                    value = 0;
                    break;
                case FlagFormula::one:
                    value = 1;
                    break;
                case FlagFormula::resultZF:
                    value = result == 0 ? 1 : 0;
                    break;
                case FlagFormula::resultSF:
                    value = bitOf(result, msb);
                    break;
                case FlagFormula::resultPF:
                    value = parity(result);
                    break;
                case FlagFormula::bitScanPF:
                    value = (snapshot.source & mask) == 0 ? 1 : parity(result);
                    break;
                case FlagFormula::asIfOne:
                    value = evalAsIfOne(fixup, snapshot, msb);
                    break;
                case FlagFormula::lastStep:
                    value = evalLastStep(fixup, result, flagsOut, msb);
                    break;
                default:
                    continue;
            }

            flags = (flags & ~(std::uint64_t{ 1 } << flagBit)) | (value << flagBit);
        }

        ctx.flags = flags;
    }

} // namespace zyemu::models
