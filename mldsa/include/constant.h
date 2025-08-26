#pragma once

// #include <cstdint>

// #include "config.h"

// // Common constant for the dilithium
// constexpr int64_t SEEDBYTES = 32;
// constexpr int64_t CRHBYTES = 64;
// constexpr int64_t TRBYTES = 64;
// constexpr int64_t RNDBYTES = 32;
// constexpr int64_t N = 256;
// constexpr int64_t Q = 8380417;
// constexpr int64_t D = 13;
// constexpr int64_t ROOT_OF_UNITY = 1753;
// #define MONT -4186625  // 2^32 % Q
// #define QINV 58728449  // q^(-1) mod 2^32

// // Default mode if not specified
// constexpr uint8_t ML_DSA_MODE = 2;

// // constexpr auto PARAM_SELECTION() {
// //     struct DilithiumParams {
// //         int64_t K, L, ETA, TAU, BETA, GAMMA1, GAMMA2, OMEGA, CTILDEBYTES;
// //     };

// //     if (ML_DSA_MODE == 2) {
// //         return DilithiumParams{
// //             4,               // K
// //             4,               // L
// //             2,               // ETA
// //             39,              // TAU
// //             78,              // BETA
// //             (1 << 17),       // GAMMA1
// //             ((Q - 1) / 88),  // GAMMA2
// //             80,              // OMEGA
// //             32               // CTILDEBYTES
// //         };
// //     } else if (ML_DSA_MODE == 3) {
// //         return DilithiumParams{
// //             6,               // K
// //             5,               // L
// //             4,               // ETA
// //             49,              // TAU
// //             196,             // BETA
// //             (1 << 19),       // GAMMA1
// //             ((Q - 1) / 32),  // GAMMA2
// //             55,              // OMEGA
// //             48               // CTILDEBYTES
// //         };
// //     } else if (ML_DSA_MODE == 5) {
// //         return DilithiumParams{
// //             8,               // K
// //             7,               // L
// //             2,               // ETA
// //             60,              // TAU
// //             120,             // BETA
// //             (1 << 19),       // GAMMA1
// //             ((Q - 1) / 32),  // GAMMA2
// //             75,              // OMEGA
// //             64               // CTILDEBYTES
// //         };
// //     } else {
// //         // Default to mode 2 or add error handling as needed
// //         return DilithiumParams{4,  4, 2, 39, 78, (1 << 17), ((Q - 1) /
// 88),
// //                                80, 32};
// //     }
// // }

// // constexpr auto params = PARAM_SELECTION();

// // constexpr int64_t K = params.K;
// // constexpr int64_t L = params.L;
// // constexpr int64_t ETA = params.ETA;
// // constexpr int64_t TAU = params.TAU;
// // constexpr int64_t BETA = params.BETA;
// // constexpr int64_t GAMMA1 = params.GAMMA1;
// // constexpr int64_t GAMMA2 = params.GAMMA2;
// // constexpr int64_t OMEGA = params.OMEGA;
// // constexpr int64_t CTILDEBYTES = params.CTILDEBYTES;

// // Helper macros for mode selection
// #define IF_MODE2 (ML_DSA_MODE == 2)
// #define IF_MODE3 (ML_DSA_MODE == 3)
// #define IF_MODE5 (ML_DSA_MODE == 5)

// constexpr int64_t K = IF_MODE2 ? 4 : (IF_MODE3 ? 6 : (IF_MODE5 ? 8 : 4));
// constexpr int64_t L = IF_MODE2 ? 4 : (IF_MODE3 ? 5 : (IF_MODE5 ? 7 : 4));
// constexpr int64_t ETA = IF_MODE2 ? 2 : (IF_MODE3 ? 4 : (IF_MODE5 ? 2 : 2));
// constexpr int64_t TAU = IF_MODE2 ? 39 : (IF_MODE3 ? 49 : (IF_MODE5 ? 60 :
// 39)); constexpr int64_t BETA =
//     IF_MODE2 ? 78 : (IF_MODE3 ? 196 : (IF_MODE5 ? 120 : 78));
// constexpr int64_t GAMMA1 =
//     IF_MODE2 ? (1 << 17) : ((IF_MODE3 || IF_MODE5) ? (1 << 19) : (1 << 17));
// constexpr int64_t GAMMA2 =
//     IF_MODE2 ? ((Q - 1) / 88)
//              : ((IF_MODE3 || IF_MODE5) ? ((Q - 1) / 32) : ((Q - 1) / 88));
// constexpr int64_t OMEGA =
//     IF_MODE2 ? 80 : (IF_MODE3 ? 55 : (IF_MODE5 ? 75 : 80));
// constexpr int64_t CTILDEBYTES =
//     IF_MODE2 ? 32 : (IF_MODE3 ? 48 : (IF_MODE5 ? 64 : 32));

// // Derived parameters for polynomial and vector packing
// constexpr uint32_t POLYT1_PACKEDBYTES = 320;
// constexpr uint32_t POLYT0_PACKEDBYTES = 416;
// constexpr uint32_t POLYVECH_PACKEDBYTES = (OMEGA + K);

// constexpr uint32_t POLYZ_PACKEDBYTES = (GAMMA1 == (1 << 17))   ? 576
//                                        : (GAMMA1 == (1 << 19)) ? 640
//                                                                : 0;

// // Number of bytes in case of packed byte for the algorithm
// constexpr uint32_t POLYW1_PACKEDBYTES = ((GAMMA2 == (Q - 1) / 88) ? 192 :
// 128);

// constexpr uint32_t POLYETA_PACKEDBYTES = ((ETA == 2) ? 96 : 128);

// // Crypto parameter sizes
// constexpr uint32_t CRYPTO_PUBLICKEYBYTES = (SEEDBYTES + K *
// POLYT1_PACKEDBYTES); constexpr uint32_t CRYPTO_SECRETKEYBYTES =
//     (2 * SEEDBYTES + TRBYTES + L * POLYETA_PACKEDBYTES +
//      K * POLYETA_PACKEDBYTES + K * POLYT0_PACKEDBYTES);
// constexpr uint32_t CRYPTO_BYTES =
//     (CTILDEBYTES + L * POLYZ_PACKEDBYTES + POLYVECH_PACKEDBYTES);
