#pragma once
#include <stddef.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iostream>
#include <random>
#include <stdexcept>
#include <utility>
#include <vector>

extern "C" {
#include "fips202.h"
}

#include <fcntl.h>

#include <cstdint>
#include <iostream>

#ifdef _WIN32
#include <bcrypt.h>
#include <windows.h>
#endif

#ifdef __linux__
#include <unistd.h>
#endif

class ParamSet_44 {
   public:
    // Common constant for the dilithium
    static constexpr int64_t SEEDBYTES = 32;
    static constexpr int64_t CRHBYTES = 64;
    static constexpr int64_t TRBYTES = 64;
    static constexpr int64_t RNDBYTES = 32;
    static constexpr int64_t N = 256;
    static constexpr int64_t Q = 8380417;
    static constexpr int64_t D = 13;
    static constexpr int64_t ROOT_OF_UNITY = 1753;

    static constexpr int64_t MONT = -4186625;
    static constexpr int64_t QINV = 58728449;

    static constexpr int64_t K = 4;
    static constexpr int64_t L = 4;
    static constexpr int64_t ETA = 2;
    static constexpr int64_t TAU = 39;
    static constexpr int64_t BETA = 78;
    static constexpr int64_t GAMMA1 = (1 << 17);
    static constexpr int64_t GAMMA2 = ((Q - 1) / 88);
    static constexpr int64_t OMEGA = 80;
    static constexpr int64_t CTILDEBYTES = 32;

    // Derived parameters for polynomial and vector packing
    static constexpr uint32_t POLYT1_PACKEDBYTES = 320;
    static constexpr uint32_t POLYT0_PACKEDBYTES = 416;
    static constexpr uint32_t POLYVECH_PACKEDBYTES = (OMEGA + K);

    static constexpr uint32_t POLYZ_PACKEDBYTES = (GAMMA1 == (1 << 17))   ? 576
                                                  : (GAMMA1 == (1 << 19)) ? 640
                                                                          : 0;

    // Number of bytes in case of packed byte for the algorithm
    static constexpr uint32_t POLYW1_PACKEDBYTES =
        ((GAMMA2 == (Q - 1) / 88) ? 192 : 128);

    static constexpr uint32_t POLYETA_PACKEDBYTES = ((ETA == 2) ? 96 : 128);

    // Crypto parameter sizes
    static constexpr uint32_t CRYPTO_PUBLICKEYBYTES =
        (SEEDBYTES + K * POLYT1_PACKEDBYTES);
    static constexpr uint32_t CRYPTO_SECRETKEYBYTES =
        (2 * SEEDBYTES + TRBYTES + L * POLYETA_PACKEDBYTES +
         K * POLYETA_PACKEDBYTES + K * POLYT0_PACKEDBYTES);

    static constexpr uint32_t CRYPTO_BYTES =
        (CTILDEBYTES + L * POLYZ_PACKEDBYTES + POLYVECH_PACKEDBYTES);
};

class ParamSet_65 {
   public:
    // Common constant for the dilithium
    static constexpr int64_t SEEDBYTES = 32;
    static constexpr int64_t CRHBYTES = 64;
    static constexpr int64_t TRBYTES = 64;
    static constexpr int64_t RNDBYTES = 32;
    static constexpr int64_t N = 256;
    static constexpr int64_t Q = 8380417;
    static constexpr int64_t D = 13;
    static constexpr int64_t ROOT_OF_UNITY = 1753;
    static constexpr int64_t MONT = -4186625;
    static constexpr int64_t QINV = 58728449;
    // Mode-specific parameters

    static constexpr int64_t K = 6;
    static constexpr int64_t L = 5;
    static constexpr int64_t ETA = 4;
    static constexpr int64_t TAU = 49;
    static constexpr int64_t BETA = 196;
    static constexpr int64_t GAMMA1 = (1 << 19);
    static constexpr int64_t GAMMA2 = ((Q - 1) / 32);
    static constexpr int64_t OMEGA = 55;
    static constexpr int64_t CTILDEBYTES = 48;

    // Derived parameters for polynomial and vector packing
    static constexpr uint32_t POLYT1_PACKEDBYTES = 320;
    static constexpr uint32_t POLYT0_PACKEDBYTES = 416;
    static constexpr uint32_t POLYVECH_PACKEDBYTES = (OMEGA + K);

    static constexpr uint32_t POLYZ_PACKEDBYTES = (GAMMA1 == (1 << 17))   ? 576
                                                  : (GAMMA1 == (1 << 19)) ? 640
                                                                          : 0;

    // Number of bytes in case of packed byte for the algorithm
    static constexpr uint32_t POLYW1_PACKEDBYTES =
        ((GAMMA2 == (Q - 1) / 88) ? 192 : 128);

    static constexpr uint32_t POLYETA_PACKEDBYTES = ((ETA == 2) ? 96 : 128);

    // Crypto parameter sizes
    static constexpr uint32_t CRYPTO_PUBLICKEYBYTES =
        (SEEDBYTES + K * POLYT1_PACKEDBYTES);
    static constexpr uint32_t CRYPTO_SECRETKEYBYTES =
        (2 * SEEDBYTES + TRBYTES + L * POLYETA_PACKEDBYTES +
         K * POLYETA_PACKEDBYTES + K * POLYT0_PACKEDBYTES);

    static constexpr uint32_t CRYPTO_BYTES =
        (CTILDEBYTES + L * POLYZ_PACKEDBYTES + POLYVECH_PACKEDBYTES);
};

class ParamSet_87 {
   public:
    // Common constant for the dilithium
    static constexpr int64_t SEEDBYTES = 32;
    static constexpr int64_t CRHBYTES = 64;
    static constexpr int64_t TRBYTES = 64;
    static constexpr int64_t RNDBYTES = 32;
    static constexpr int64_t N = 256;
    static constexpr int64_t Q = 8380417;
    static constexpr int64_t D = 13;
    static constexpr int64_t ROOT_OF_UNITY = 1753;
    static constexpr int64_t MONT = -4186625;
    static constexpr int64_t QINV = 58728449;

    static constexpr int64_t K = 8;
    static constexpr int64_t L = 7;
    static constexpr int64_t ETA = 2;
    static constexpr int64_t TAU = 60;
    static constexpr int64_t BETA = 120;
    static constexpr int64_t GAMMA1 = (1 << 19);
    static constexpr int64_t GAMMA2 = ((Q - 1) / 32);
    static constexpr int64_t OMEGA = 75;
    static constexpr int64_t CTILDEBYTES = 64;

    // Derived parameters for polynomial and vector packing
    static constexpr uint32_t POLYT1_PACKEDBYTES = 320;
    static constexpr uint32_t POLYT0_PACKEDBYTES = 416;
    static constexpr uint32_t POLYVECH_PACKEDBYTES = (OMEGA + K);

    static constexpr uint32_t POLYZ_PACKEDBYTES = (GAMMA1 == (1 << 17))   ? 576
                                                  : (GAMMA1 == (1 << 19)) ? 640
                                                                          : 0;

    // Number of bytes in case of packed byte for the algorithm
    static constexpr uint32_t POLYW1_PACKEDBYTES =
        ((GAMMA2 == (Q - 1) / 88) ? 192 : 128);

    static constexpr uint32_t POLYETA_PACKEDBYTES = ((ETA == 2) ? 96 : 128);

    // Crypto parameter sizes
    static constexpr uint32_t CRYPTO_PUBLICKEYBYTES =
        (SEEDBYTES + K * POLYT1_PACKEDBYTES);

    static constexpr uint32_t CRYPTO_SECRETKEYBYTES =
        (2 * SEEDBYTES + TRBYTES + L * POLYETA_PACKEDBYTES +
         K * POLYETA_PACKEDBYTES + K * POLYT0_PACKEDBYTES);

    static constexpr uint32_t CRYPTO_BYTES =
        (CTILDEBYTES + L * POLYZ_PACKEDBYTES + POLYVECH_PACKEDBYTES);
};

template <class ParamSet>
class MLDSA {
   private:
    bool test_mode;

    void SignInternal(
        uint8_t* SignMessage, size_t* SignMessageLength, const uint8_t* Mesage,
        size_t MessageLength, const uint8_t* Pre, size_t PreLenth,
        const std::array<uint8_t, ParamSet::RNDBYTES> randombuf,
        const std::array<uint8_t, ParamSet::CRYPTO_SECRETKEYBYTES>& secret_key);

    int VerifyInternal(
        const uint8_t* Signature, size_t SignatureLength,
        const uint8_t* Message, size_t MessageLength, uint8_t* Pre,
        size_t PreLength,
        const std::array<uint8_t, ParamSet::CRYPTO_PUBLICKEYBYTES>& public_key);

   public:
    /**
     * @brief Perform the fast modulo with the Montgomery Reduction
     *
     * @param a Number
     * @return int32_t Result
     */
    static int32_t montgomery_reduce(int64_t a) {
        int32_t t;

        t = (int64_t)(int32_t)a * ParamSet::QINV;
        t = (a - (int64_t)t * ParamSet::Q) >> 32;
        return t;
    }

    /**
     * @brief calculate the result = a mod ParamSet::Q
     *
     * @param a Input numnber
     * @return int32_t result of the modulo
     */
    static int32_t reduce32(int32_t a) {
        int32_t t;

        t = (a + (1 << 22)) >> 23;
        t = a - t * ParamSet::Q;
        return t;
    }

    /**
     * @brief Add the coefficient "ParamSet::Q" in case input is negative.
     * Otherwise, keep the same value
     *
     * @param a Element in the finite filed
     * @return int32_t The valuewith adding up of ParamSet::Q
     */
    static int32_t caddq(int32_t a) {
        // get the signed bit and adding the value
        a += (a >> 31) & ParamSet::Q;
        return a;
    }

    /**
     * @brief Compute the positive finite field element < ParamSet::Q
     *
     * @param a Finite field element
     * @return int32_t The positive number in the finite field of ParamSet::Q
     */
    static int32_t freeze(int32_t a) {
        // Calculate the \equiv value
        a = reduce32(a);

        // calculate and return the value after adding up the value of
        // ParamSet::Q
        return caddq(a);
    }

    /**
     * @brief Decompose HighBits and LowBits with 2^ParamSet::D factor
     * (FIPS.204)
     *
     * @param a Element in the finite field
     * @return std::pair<int32_t, int32_t> {HighBits,LowBits} pair of the
     * Power2Round
     */
    static std::pair<int32_t, int32_t> power2round(int32_t a) {
        int32_t a1, a0;

        // HighBits calculation
        a1 = (a + (1 << (ParamSet::D - 1)) - 1) >> ParamSet::D;

        // LowBits calculation
        a0 = a - (a1 << ParamSet::D);

        // return the HighBits(a1) + LowBits(a0))
        return {a0, a1};
    }

    /**
     * @brief Decompose with 2*ParamSet::GAMMA2 factor
     *
     * @param a Finite field element
     * @return std::pair<int32_t, int32_t> HighBits/LowBits in order
     */
    static std::pair<int32_t, int32_t> decompose(int32_t a) {
        // return the value
        int32_t a1{0}, a0{0};

        // calculate the HighBits
        a1 = (a + 127) >> 7;

        if (ParamSet::GAMMA2 == ((ParamSet::Q - 1) / 32)) {
            a1 = (a1 * 1025 + (1 << 21)) >> 22;
            a1 &= 15;
        } else if ((ParamSet::GAMMA2) == ((ParamSet::Q - 1) / 88)) {
            a1 = (a1 * 11275 + (1 << 23)) >> 24;
            a1 ^= ((43 - a1) >> 31) & a1;
        }

        // calculate the LowBits
        a0 = a - a1 * 2 * ParamSet::GAMMA2;

        // Quite not optimized here since some step in C can not copy directly
        // into the C++ code
        int32_t condition = (ParamSet::Q - 1) / 2 - a0;
        int32_t shifted = condition >> 31;
        int32_t masked = shifted & ParamSet::Q;
        a0 -= masked;
        // Return the a1 and the a0
        return {a0, a1};
    }

    /**
     * @brief This take 100% from Dilithium Ref. Make hint for high bit
     *
     * @param a0
     * @param a1
     * @return uint32_t Hint result
     */
    static uint32_t make_hint(int32_t a0, int32_t a1) {
        // return value
        uint32_t retVal = 0;
        if ((a0 > ParamSet::GAMMA2) || (a0 < -ParamSet::GAMMA2) ||
            (a0 == -ParamSet::GAMMA2 && a1 != 0)) {
            retVal = 1;
        }
        return retVal;
    }

    /**
     * @brief Use hint function. This take directly from Dilithium Signature
     * Source Code
     *
     * @param a coefficient
     * @param hint Hint for updating
     * @return int32_t
     */
    static int32_t use_hint(int32_t a, uint32_t hint) {
        /* Get the high bit and low bit according to the hint */
        auto [a0, a1] = decompose(a);

        /* no hint required, return the the default value */
        if (hint == 0) {
            return a1;
        }
        if (ParamSet::GAMMA2 == (ParamSet::Q - 1) / 32) {
            if (a0 > 0) {
                return (a1 + 1) & 15;
            }

            else {
                return (a1 - 1) & 15;
            }

        } else if (ParamSet::GAMMA2 == (ParamSet::Q - 1) / 88) {
            if (a0 > 0) {
                return (a1 == 43) ? 0 : a1 + 1;
            } else {
                return (a1 == 0) ? 43 : a1 - 1;
            }
        }
    }

#ifdef __linux__
    bool get_random_bytes(uint8_t* buffer, size_t length) {
        // Call the urandom from Raspberry Pi kernel for getting the random byte
        // uniformly
        int random_fd = open("/dev/urandom", O_RDONLY);
        if (random_fd < 0) {
            return false;  // Failed to open /dev/urandom
        }

        ssize_t result = read(random_fd, buffer, length);
        close(random_fd);

        // If the number of
        return (result == static_cast<ssize_t>(length));
    }
#elif defined(_WIN32)
    bool get_random_bytes(uint8_t* buffer, size_t length) {
        HCRYPTPROV ctx;
        size_t len;

        if (!CryptAcquireContext(&ctx, NULL, NULL, PROV_RSA_FULL,
                                 CRYPT_VERIFYCONTEXT))
            abort();

        while (length > 0) {
            len = (length > 1048576) ? 1048576 : length;
            if (!CryptGenRandom(ctx, len, (BYTE*)buffer)) abort();

            buffer += len;
            length -= len;
        }

        if (!CryptReleaseContext(ctx, 0)) abort();
    }
#else
    /**
        Fallback case to avoid compilation break
    */
    bool get_random_bytes(uint8_t* buffer, size_t length) {
        for (size_t i = 0; i < length; ++i) {
            buffer[i] = 0u;
        }
    }
#endif

    // Block size
    static constexpr uint32_t STREAM128_BLOCKBYTES = SHAKE128_RATE;
    static constexpr uint32_t STREAM256_BLOCKBYTES = SHAKE256_RATE;

    /**
     * @brief SHAKE128 init stream
     *
     * @param state Input state
     * @param seed Seed of SHAKE128
     * @param nonce 2 nonce bytes
     */
    static void shake128_stream_init(
        keccak_state* state,
        const std::array<uint8_t, ParamSet::SEEDBYTES> seed, uint16_t nonce) {
        // Nonce 2 bytes buffer
        uint8_t buf_nonce[2];

        // Fill the nonce bytes into the buffer
        buf_nonce[0] = static_cast<uint8_t>(nonce);
        buf_nonce[1] = static_cast<uint8_t>(nonce >> 8u);

        // Init of the shake
        shake128_init(state);

        // Absorb of the shake
        shake128_absorb(state, seed.data(), ParamSet::SEEDBYTES);

        // 2nd absrob
        shake128_absorb(state, buf_nonce, 2);

        // finialize
        shake128_finalize(state);
    }

    /**
     * @brief SHAKE256 init stream
     *
     * @param state the Keccak state
     * @param seed  Seed buffer of the shake256 buffer
     * @param nonce 2 nonce bytes
     */
    static void shake256_stream_init(
        keccak_state* state, const std::array<uint8_t, ParamSet::CRHBYTES> seed,
        uint16_t nonce) {
        // Nonce 2 bytes buffer
        uint8_t buf_nonce[2];

        // Fill the nonce bytes into the buffer
        buf_nonce[0] = static_cast<uint8_t>(nonce);
        buf_nonce[1] = static_cast<uint8_t>(nonce >> 8u);

        /* Init state */
        shake256_init(state);

        /* 1st absrob */
        shake256_absorb(state, seed.data(), ParamSet::CRHBYTES);

        /* 2nd absorb */
        shake256_absorb(state, buf_nonce, 2);

        /* final state */
        shake256_finalize(state);
    }

    class Polynomial {
       private:
        std::array<int32_t, ParamSet::N> _coeffs;  // coefficient of the data
        bool ntt_status;  // current status of the ntt transform of polynomial
        uint32_t _coefficient_from_3bytes(int32_t* coeff, uint32_t length,
                                          const uint8_t* buf, uint32_t buflen);
        uint32_t _coefficient_from_halfbyte(int32_t* coeff, uint32_t length,
                                            const uint8_t* buf,
                                            uint32_t buflen);

        // constant for handling the buffer block of the stream function
        static constexpr uint32_t POLY_UNIFORM_NBLOCKS =
            ((768 + STREAM128_BLOCKBYTES - 1) / STREAM128_BLOCKBYTES);

        static constexpr uint32_t POLY_UNIFORM_ETA_NBLOCKS =
            (ParamSet::ETA == 2)
                ? ((136 + STREAM256_BLOCKBYTES - 1) / STREAM256_BLOCKBYTES)
                : ((227 + STREAM256_BLOCKBYTES - 1) / STREAM256_BLOCKBYTES);

        static constexpr uint32_t POLY_UNIFORM_GAMMA1_NBLOCKS =
            ((ParamSet::POLYZ_PACKEDBYTES + STREAM256_BLOCKBYTES - 1) /
             STREAM256_BLOCKBYTES);

       public:
        // Constructor
        explicit Polynomial();
        bool get_ntt_status(void);

        // Set and the get method for handling the data
        int32_t get_value(size_t index);
        void set_value(size_t index, int32_t value);
        void fill(int32_t value);

        // Finite field operator
        void NTT(void);
        void invNTT(void);
        void reduced(void);
        void negative_add_Q(void);
        void shift_toleft_2D(void);
        void poly_add(const Polynomial& poly);
        // decompose funtion
        void power2round(Polynomial& lowbits_poly, Polynomial& highbits_poly);
        void decompose(Polynomial& lowbits_poly, Polynomial& highbits_poly);

        // hint related methods
        uint32_t make_hint(const Polynomial& lowbits_poly,
                           const Polynomial& highbits_poly);
        void use_hint(const Polynomial& highbits_poly,
                      const Polynomial& hints_poly);
        // Polynomial ntt_domain_multiply(const Polynomial& poly_left, const
        // Polynomial& poly_right); -> implement with the friend function
        bool norm_check(int32_t bound) const;

        // polynomial uniform (from SHAKE function)
        void polynomial_poly_uniform(
            const std::array<uint8_t, ParamSet::SEEDBYTES>& seed,
            uint16_t nonce);
        void polynomial_uniform_eta(
            const std::array<uint8_t, ParamSet::CRHBYTES>& seed,
            uint16_t nonce);
        void polynomial_uniform_gamma1(
            const std::array<uint8_t, ParamSet::CRHBYTES>& seed,
            uint16_t nonce);
        void polynomial_sample_in_ball(
            const std::array<uint8_t, ParamSet::CTILDEBYTES>& seed);

        // pack + unpack function
        void polyeta_pack(uint8_t* buf);
        void polyt1_pack(uint8_t* buf);
        void polyt0_pack(uint8_t* buf);
        void polyz_pack(uint8_t* buf);
        void polyw1_pack(uint8_t* buf);

        void polyeta_unpack(const uint8_t* a);
        void polyt1_unpack(const uint8_t* a);
        void polyt0_unpack(const uint8_t* a);
        void polyz_unpack(const uint8_t* buf);

        // Operator overloading
        Polynomial& operator+=(
            const Polynomial& poly);  // adding 2 polynomials
                                      // (!!! no ParamSet::Q reduction)
        Polynomial& operator-=(
            const Polynomial& poly);  // substracting 2 polynomials
        Polynomial& operator*=(
            const Polynomial& poly);  // multiplting 2 polynomial
                                      // in case of the monetegry

        // copy constructor
        Polynomial(const Polynomial& other);  // Copy constructor
        Polynomial& operator=(
            const Polynomial& other);  // Copy assignment operator

        // friend operator
        template <class T>
        friend typename MLDSA<T>::Polynomial operator+(
            const typename MLDSA<T>::Polynomial& poly_left,
            const typename MLDSA<T>::Polynomial& poly_right);

        template <class T>
        friend typename MLDSA<T>::Polynomial operator-(
            const typename MLDSA<T>::Polynomial& poly_left,
            const typename MLDSA<T>::Polynomial& poly_right);

        template <class T>
        friend typename MLDSA<T>::Polynomial operator*(
            typename MLDSA<T>::Polynomial poly_left,
            const typename MLDSA<T>::Polynomial& poly_right);

        // friend hint function
        template <class T>
        friend uint32_t poly_make_hint(
            typename MLDSA<T>::Polynomial& hints_poly,
            const typename MLDSA<T>::Polynomial& lowbits_poly,
            const typename MLDSA<T>::Polynomial& highbits_poly);

        template <class T>
        friend void poly_use_hint(
            typename MLDSA<T>::Polynomial& corrected_poly,
            const typename MLDSA<T>::Polynomial& highbits_poly,
            const typename MLDSA<T>::Polynomial& hints_poly);

        template <class T>
        friend typename MLDSA<T>::Polynomial ntt_domain_multiply(
            const typename MLDSA<T>::Polynomial& poly_left,
            const typename MLDSA<T>::Polynomial& poly_right);
    };
    // template <size_t M, size_t ParamSet::N>
    // class PolyMatrix;

    template <size_t Mm>
    class PolyVector {
       private:
        std::array<Polynomial, Mm> _poly_vector;
        size_t _vector_size;
        template <size_t _M, size_t _N>
        friend class PolyMatrix;  // for making matrix can reed the internal
                                  // vector

        // template <size_t _M, size_t _N>
        // friend PolyVector<_N> matrix_multiply(const PolyMatrix<_M, _N>&,
        //                                       const PolyVector<_M>&);

       public:
        /**
         * @brief Construct a new Poly Vector object
         *
         */
        explicit PolyVector() : _vector_size{Mm} {}

        /**
         * @brief This BRIDGE will be removed soon. Un-wanted method
         *
         * @param index
         * @return Polynomial&
         */
        Polynomial& access_poly_at(size_t index) {
            return _poly_vector.at(index);
        }

        /**
         * @brief Copy constructor for deep copying
         *
         * @param other The PolyVector to copy from
         */
        PolyVector(const PolyVector<Mm>& other)
            : _vector_size(other._vector_size) {
            // Deep copy each polynomial in the vector
            for (size_t i = 0; i < Mm; i++) {
                this->_poly_vector[i] = other._poly_vector[i];
            }
        }

        /**
         * @brief Copy assignment operator for deep copying
         *
         * @param other The PolyVector to copy from
         * @return PolyVector<Mm>& Reference to this object
         */
        PolyVector<Mm>& operator=(const PolyVector<Mm>& other) {
            // Self-assignment check
            if (this == &other) {
                return *this;
            }

            // Copy the size
            this->_vector_size = other._vector_size;

            // Deep copy each polynomial in the vector
            for (size_t i = 0; i < Mm; i++) {
                this->_poly_vector[i] = other._poly_vector[i];
            }

            return *this;
        }

        /**
         * @brief Uniform the vector with the value of
         * @status tested
         * @param seed
         * @param nonce
         */
        void vector_uniform_eta(
            const std::array<uint8_t, ParamSet::CRHBYTES>& seed,
            uint16_t nonce) {
            for (auto ctr = 0; ctr < Mm; ctr++) {
                this->_poly_vector.at(ctr).polynomial_uniform_eta(seed,
                                                                  nonce++);
            }
        }

        /**
         * @brief Uniform vector in the gamma range
         * @status tested
         * @param seed Seed for Shake function
         * @param nonce Nonce byte
         */
        void vector_uniform_gamma1(
            const std::array<uint8_t, ParamSet::CRHBYTES>& seed,
            uint16_t nonce) {
            for (auto ctr = 0; ctr < Mm; ctr++) {
                this->_poly_vector.at(ctr).polynomial_uniform_gamma1(
                    seed, Mm * nonce + ctr);
            }
        }

        /**
         * @brief Reduced the polynomial
         *
         */
        void vector_reduced() {
            for (Polynomial& element : this->_poly_vector) {
                element.reduced();
            }
        }

        /**
         * @brief Add two two Poly vector together (return by value)
         * @status TESTED
         * @param a First Vector
         * @param b Second Vector
         * @return PolyVector<Mm>
         */
        friend PolyVector<Mm> operator+(const PolyVector<Mm>& a,
                                        const PolyVector<Mm>& b) {
            PolyVector<Mm> result;

            for (auto i = 0; i < Mm; i++) {
                result._poly_vector[i] = operator+
                    <ParamSet>(a._poly_vector[i], b._poly_vector[i]);
            }

            return result;
        }

        /**
         * @brief Substract two Poly vector (return by value)
         * @status TESTED
         * @param a First Vector
         * @param b Second Vector
         * @return PolyVector<Mm>
         */
        friend PolyVector<Mm> operator-(const PolyVector<Mm>& a,
                                        const PolyVector<Mm>& b) {
            PolyVector<Mm> result;

            for (auto i = 0; i < Mm; i++) {
                result._poly_vector[i] = operator-
                    <ParamSet>(a._poly_vector[i], b._poly_vector[i]);
            }

            return result;
        }

        /**
         * @brief Convert the poly vector into the NTT domain (Or Frequency
         * domain)
         * @status: tested
         */
        void vector_NTT() {
            for (Polynomial& poly : this->_poly_vector) {
                poly.NTT();
            }
        }

        /**
         * @brief Convert the poly back to Polynomial domain (or time domain)
         * @status: tested
         */
        void vector_invNTT() {
            for (Polynomial& poly : this->_poly_vector) {
                poly.invNTT();
            }
        }

        /**
         * @brief Perform the pointwise polynomial in the NTT domain. Return by
         * value
         * @ref polyveck_pointwise_poly_montgomery
         * @status: tested
         * @param a First operand
         * @param b Second operand
         * @return PolyVector<Mm> Poly that contain the pointwise multiplication
         */
        friend PolyVector<Mm> vector_pointwise_multiply(
            const PolyVector<Mm>& a, const PolyVector<Mm>& b) {
            PolyVector<Mm> result;
            for (size_t i = 0; i < Mm; i++) {
                result._poly_vector.at(i) = ntt_domain_multiply<ParamSet>(
                    a._poly_vector.at(i), b._poly_vector.at(i));
            }
            return result;
        }

        /**
         * @brief Multiply in the NTT domain. Return by the reference
         * @status TESTED
         * @param result Reference return
         * @param a Poly a
         * @param b Poly b
         */
        friend void vector_pointwise_multiply(PolyVector<Mm>& result,
                                              const PolyVector<Mm>& a,
                                              const PolyVector<Mm>& b) {
            for (size_t i = 0; i < Mm; i++) {
                result._poly_vector.at(i) = ntt_domain_multiply<ParamSet>(
                    a._poly_vector.at(i), b._poly_vector.at(i));
            }
        }

        /**
         * @brief Perform the pointwise polynomial in the NTT domain betwen the
         poly and vector. Return by value

         * @status: NOT-TESTED
         * @param a First operand
         * @param b Second operand
         * @return PolyVector<Mm> Poly that contain the pointwise multiplication
         */
        friend PolyVector<Mm> vector_and_poly_pointwise_multiply(
            const Polynomial& a, const PolyVector<Mm>& b) {
            PolyVector<Mm> result;
            for (size_t i = 0; i < Mm; i++) {
                result._poly_vector.at(i) =
                    ntt_domain_multiply<ParamSet>(a, b._poly_vector.at(i));
            }
            return result;
        }

        /**
         * @brief Multiply in the NTT domain between the poly and vector. Return
         * by the reference
         * @status NOT-TESTED
         * @param result Reference return
         * @param a Poly a
         * @param b Poly b
         */
        friend void vector_and_poly_pointwise_multiply(
            PolyVector<Mm>& result, const Polynomial& a,
            const PolyVector<Mm>& b) {
            for (size_t i = 0; i < Mm; i++) {
                result._poly_vector.at(i) =
                    ntt_domain_multiply<ParamSet>(a, b._poly_vector.at(i));
            }
        }

        /**
         * @brief Vector multiply in the NTT domain (return by value)
         * status: TESTED
         * @param a First operand
         * @param b Second operand
         * @return Polynomial Return by value
         */
        friend Polynomial vector_pointwise_multiply_accumulate(
            const PolyVector<Mm>& a, const PolyVector<Mm>& b) {
            Polynomial result;
            Polynomial temp;
            // first initial
            result = ntt_domain_multiply<ParamSet>(a._poly_vector.at(0),
                                                   b._poly_vector.at(0));

            for (size_t i = 1; i < Mm; i++) {
                temp = ntt_domain_multiply<ParamSet>(a._poly_vector.at(i),
                                                     b._poly_vector.at(i));
                result += temp;
            }
            return result;
        }

        /**
         * @brief Vector multiply in the NTT domain. (Return by reference)
         * @status tested
         * @param result Vector multiplication result
         * @param a First operand
         * @param b Second operand
         */
        friend void vector_pointwise_multiply_accumulate(
            Polynomial& result, const PolyVector<Mm>& a,
            const PolyVector<Mm>& b) {
            Polynomial temp;
            // first initial
            result = ntt_domain_multiply<ParamSet>(a._poly_vector.at(0),
                                                   b._poly_vector.at(0));

            for (size_t i = 1; i < Mm; i++) {
                temp = ntt_domain_multiply<ParamSet>(a._poly_vector.at(i),
                                                     b._poly_vector.at(i));
                result += temp;
            }
        }

        /**
         * @brief Check if the norm is larger than expected
         * @status TESTED
         * @param bound Bound for the validation
         * @return true Bound constraint is not valid
         * @return false Good coefficient
         */
        bool vector_checknorm(int32_t bound) const {
            bool retVal = false;
            for (const Polynomial& element : this->_poly_vector) {
                if (element.norm_check(bound)) {
                    retVal = true;
                    break;
                }
            }
            return retVal;
        }

        /**
         * @brief Add the value of the ParamSet::Q in case of the negative
         * @status tested
         */
        void vector_caddq(void) {
            for (Polynomial& element : this->_poly_vector) {
                element.negative_add_Q();
            }
        }

        /**
         * @brief Shift all the coefficient in the vector to left 2^ParamSet::D
         * element
         * @status tested
         */
        void vector_shiftl(void) {
            for (Polynomial& element : this->_poly_vector) {
                element.shift_toleft_2D();
            }
        }

        /**
         * @brief Split the vector of Power2Round (2^ParamSet::D)
         * @status TESTED
         * @param vector_highbits HighBits reference vector
         * @param vector_lowbits LowBits reference vector
         */
        void vector_power2round(PolyVector<Mm>& vector_highbits,
                                PolyVector<Mm>& vector_lowbits) {
            for (size_t i = 0; i < Mm; i++) {
                this->_poly_vector.at(i).power2round(
                    vector_lowbits._poly_vector.at(i),
                    vector_highbits._poly_vector.at(i));
            }
        }

        /**
         * @brief Split the vector into 2 part with the factor of
         * 2*ParamSet::GAMMA2
         * @ status tested
         *
         * @param vector_highbits HighBits vector reference
         * @param vector_lowbits LowBits vector reference
         */
        void vector_decompose(PolyVector<Mm>& vector_highbits,
                              PolyVector<Mm>& vector_lowbits) {
            for (size_t i = 0; i < Mm; i++) {
                this->_poly_vector.at(i).decompose(
                    vector_lowbits._poly_vector.at(i),
                    vector_highbits._poly_vector.at(i));
            }
        }

        /**
         * @brief Friend function: Make hints for Sig verification (with input
         * of HighBits and LowBits) with reference parameter
         * @status TESTED
         * @param vector_hints reference to the Hints Vector
         * @param vector_lowbits (constant) reference to
         * @param vector_highbits
         * @return uint32_t Total hint that needed
         */
        friend uint32_t vector_make_hint(
            PolyVector<Mm>& vector_hints, const PolyVector<Mm>& vector_lowbits,
            const PolyVector<Mm>& vector_highbits) {
            // local variable for the return value
            uint32_t sum{0};
            // make hint from input vector
            for (size_t i = 0; i < Mm; i++) {
                sum += poly_make_hint<ParamSet>(
                    vector_hints._poly_vector.at(i),
                    vector_lowbits._poly_vector.at(i),
                    vector_highbits._poly_vector.at(i));
            }
            return sum;
        }

        /**
         * @brief (Method based) Make hint based for Sig verification
         * @status TESTED
         * @param vector_lowbits Vector that contain LowBits
         * @param vector_highbits Vector that contain HighBits
         * @return uint32_t Total hint that needed
         */
        uint32_t vector_make_hint(const PolyVector<Mm>& vector_lowbits,
                                  const PolyVector<Mm>& vector_highbits) {
            // return value
            uint32_t sum{0};
            // make hint and store into the current vector
            for (size_t i = 0; i < Mm; i++) {
                sum += this->_poly_vector.at(i).make_hint(
                    vector_lowbits._poly_vector.at(i),
                    vector_highbits._poly_vector.at(i));
            }
            return sum;
        }

        /**
         * @brief (Friend function) Use hint and update the correct vector
         * @status TESTED
         * @param vector_corrected HighBits vector with corrected value
         * @param vector_highbits Input highbits for checking
         * @param vector_hints Hint vector
         */
        friend void vector_use_hint(PolyVector<Mm>& vector_corrected,
                                    const PolyVector<Mm>& vector_highbits,
                                    const PolyVector<Mm> vector_hints) {
            for (size_t i = 0; i < Mm; i++) {
                poly_use_hint<ParamSet>(vector_corrected._poly_vector.at(i),
                                        vector_highbits._poly_vector.at(i),
                                        vector_hints._poly_vector.at(i));
            }
        }

        /**
         * @brief (Method based) Use hint and update corrected vector (object
         * attribute)
         * @status tested
         * @param vector_highbits HighBits needed for correction
         * @param vector_hints Hints for the correction
         */
        void vector_use_hint(const PolyVector<Mm>& vector_highbits,
                             const PolyVector<Mm> vector_hints) {
            for (size_t i = 0; i < Mm; i++) {
                this->_poly_vector.at(i).use_hint(
                    vector_highbits._poly_vector.at(i),
                    vector_hints._poly_vector.at(i));
            }
        }

        /**
         * @brief Pack the poly of the w1 into the buffer;
         * @status TESTED
         * @param buf Buffer for packaging
         */
        void vector_packw1(uint8_t* buf) {
            for (size_t i = 0; i < Mm; ++i) {
                this->_poly_vector.at(i).polyw1_pack(
                    &buf[i * ParamSet::POLYW1_PACKEDBYTES]);
            }
        }

        /**
         * @brief Pack t1 into the buffer
         *
         * @param buf Pointer to the buffer
         */
        void vector_packt1(uint8_t* buf) {
            for (size_t i = 0; i < Mm; ++i) {
                this->_poly_vector.at(i).polyt1_pack(
                    &buf[i * ParamSet::POLYT1_PACKEDBYTES]);
            }
        }

        void vector_packt0(uint8_t* buf) {
            for (size_t i = 0; i < Mm; ++i) {
                this->_poly_vector.at(i).polyt0_pack(
                    &buf[i * ParamSet::POLYT0_PACKEDBYTES]);
            }
        }

        void vector_unpackt0(const uint8_t* buf) {
            for (size_t i = 0; i < Mm; ++i) {
                this->_poly_vector.at(i).polyt0_unpack(
                    &buf[i * ParamSet::POLYT0_PACKEDBYTES]);
            }
        }

        void vector_unpackt1(const uint8_t* buf) {
            for (size_t i = 0; i < Mm; ++i) {
                this->_poly_vector.at(i).polyt1_unpack(
                    &buf[i * ParamSet::POLYT1_PACKEDBYTES]);
            }
        }

        /**
         * @brief Pack the vector with the eta size
         *
         * @param buf Pointer to the buffer
         */
        void vector_packeta(uint8_t* buf) {
            for (size_t i = 0; i < Mm; ++i) {
                this->_poly_vector.at(i).polyeta_pack(
                    &buf[i * ParamSet::POLYETA_PACKEDBYTES]);
            }
        }

        void vector_unpacketa(const uint8_t* buf) {
            for (size_t i = 0; i < Mm; ++i) {
                this->_poly_vector.at(i).polyeta_unpack(
                    &buf[i * ParamSet::POLYETA_PACKEDBYTES]);
            }
        }

        void vector_packz(uint8_t* buf) {
            for (size_t i = 0; i < Mm; ++i) {
                this->_poly_vector.at(i).polyz_pack(
                    &buf[i * ParamSet::POLYZ_PACKEDBYTES]);
            }
        }

        void vector_unpackz(const uint8_t* buf) {
            for (size_t i = 0; i < Mm; ++i) {
                this->_poly_vector.at(i).polyz_unpack(
                    &buf[i * ParamSet::POLYZ_PACKEDBYTES]);
            }
        }

        /**
         * @brief Fill for testing purpose
         *
         * @param value Value will be filled for all of the vector
         */
        void fill(int32_t value) {
            for (auto& poly : this->_poly_vector) {
                poly.fill(value);
            }
        }
    };

    /**
     * @brief MATRIX with the size of !!!Important: --->[Nm,Mm]<--- !!!Important
     * | Not: ---> [Mm, Nm] <---
     *
     * @tparam Mm This euqal to ParamSet::L in the matrix context
     * @tparam Nm This equal to ParamSet::K in the matrix context
     */
    template <size_t Mm, size_t Nm>
    class PolyMatrix {
       private:
        std::array<PolyVector<Mm>, Nm> _poly_matrix;
        size_t size_row{0};
        size_t size_colum{0};

       public:
        explicit PolyMatrix() : size_row{Mm}, size_colum{Nm} {}

        /**
         * @brief Copy constructor for deep copying
         *
         * @param other The PolyMatrix to copy from
         */
        PolyMatrix(const PolyMatrix<Mm, Nm>& other)
            : size_row(other.size_row), size_colum(other.size_colum) {
            // Deep copy each PolyVector in the matrix
            for (size_t i = 0; i < Nm; i++) {
                this->_poly_matrix[i] = other._poly_matrix[i];
            }
        }

        /**
         * @brief Copy assignment operator for deep copying
         *
         * @param other The PolyMatrix to copy from
         * @return PolyMatrix<Mm, Nm>& Reference to this object
         */
        PolyMatrix<Mm, Nm>& operator=(const PolyMatrix<Mm, Nm>& other) {
            // Self-assignment check
            if (this == &other) {
                return *this;
            }

            // Copy the dimensions
            this->size_row = other.size_row;
            this->size_colum = other.size_colum;

            // Deep copy each PolyVector in the matrix
            for (size_t i = 0; i < Nm; i++) {
                this->_poly_matrix[i] = other._poly_matrix[i];
            }

            return *this;
        }
        /**
         * @brief Expand the matrix based on the seed
         * @status TESTED
         * @param rho Seed for generating
         */
        void expand(const std::array<uint8_t, ParamSet::SEEDBYTES>& rho) {
#pragma omp parallel for
            for (size_t i = 0; i < Nm; i++) {
#pragma omp simd
                for (size_t j = 0; j < Mm; j++) {
                    // Uniform based on the Shake128 and the nonce byte
                    this->_poly_matrix[i]
                        .access_poly_at(j)
                        .polynomial_poly_uniform(rho, ((i << 8) + j));
                }
            }
        }

        /**
         * @brief Matrix multiplication [Nm, Mm] * [Mm, 1]= [Nm, 1]
         * @status: TESTED
         * @param matrix
         * @param vector
         * @return PolyVector<Nm>
         */
        friend PolyVector<Nm> matrix_multiply(const PolyMatrix<Mm, Nm>& matrix,
                                              const PolyVector<Mm>& vector) {
            PolyVector<Nm> result;
#pragma omp parallel for simd
            for (size_t i = 0; i < Nm; i++) {
                result.access_poly_at(i) = vector_pointwise_multiply_accumulate(
                    matrix._poly_matrix.at(i), vector);
            }
            return result;  // You were missing the return statement
        }

        void fill(int32_t value) {
            for (PolyVector<Mm> vector : this->_poly_matrix) {
                vector.fill(value);
            }
        }
    };

    MLDSA();
    MLDSA(bool mode);

    void pkEncode(
        const std::array<uint8_t, ParamSet::SEEDBYTES>& rho,
        PolyVector<ParamSet::K> t1,
        std::array<uint8_t, ParamSet::CRYPTO_PUBLICKEYBYTES>& pkArray);

    void skEncode(
        const std::array<uint8_t, ParamSet::SEEDBYTES>& rho,
        const std::array<uint8_t, ParamSet::TRBYTES>& tr,
        const std::array<uint8_t, ParamSet::SEEDBYTES>& key,
        PolyVector<ParamSet::L>& s1, PolyVector<ParamSet::K>& s2,
        PolyVector<ParamSet::K>& t0,
        std::array<uint8_t, ParamSet::CRYPTO_SECRETKEYBYTES>& skArray);

    void skDecode(
        std::array<uint8_t, ParamSet::SEEDBYTES>& rho,
        std::array<uint8_t, ParamSet::TRBYTES>& tr,
        std::array<uint8_t, ParamSet::SEEDBYTES>& key,
        PolyVector<ParamSet::K>& t0, PolyVector<ParamSet::L>& s1,
        PolyVector<ParamSet::K>& s2,
        const std::array<uint8_t, ParamSet::CRYPTO_SECRETKEYBYTES>& secret_key);

    void pkDecode(
        std::array<uint8_t, ParamSet::SEEDBYTES>& rho,
        PolyVector<ParamSet::K>& t1,
        const std::array<uint8_t, ParamSet::CRYPTO_PUBLICKEYBYTES>& public_key);

    void sigEncode(
        uint8_t* SignMessage,
        const std::array<uint8_t, ParamSet::CTILDEBYTES>& sample_in_ball_seed,
        PolyVector<ParamSet::L>& z, PolyVector<ParamSet::K>& h);

    int sigDecode(
        std::array<uint8_t, ParamSet::CTILDEBYTES>& sample_in_ball_seed,
        PolyVector<ParamSet::L>& z, PolyVector<ParamSet::K>& h,
        const uint8_t* Signature);

    void KeyGen(std::array<uint8_t, ParamSet::CRYPTO_PUBLICKEYBYTES>& pkInArr,
                std::array<uint8_t, ParamSet::CRYPTO_SECRETKEYBYTES>& skInArr);

    int Sign(
        uint8_t* SignMessage, size_t* SignMessageLength, const uint8_t* Mesage,
        size_t MessageLength, const uint8_t* ctx, size_t ctxlen,
        const std::array<uint8_t, ParamSet::CRYPTO_SECRETKEYBYTES>& secret_key);

    int Verify(
        const uint8_t* Signature, size_t SignatureLength,
        const uint8_t* Message, size_t MessageLength, const uint8_t* ctx,
        size_t ctxlen,
        const std::array<uint8_t, ParamSet::CRYPTO_PUBLICKEYBYTES>& public_key);

    typedef keccak_state stream128_state;
    typedef keccak_state stream256_state;
};

#include "mldsa.tpp"
#include "poly_algo.tpp"

// Explicit template instantiations
template class MLDSA<ParamSet_44>;
template class MLDSA<ParamSet_65>;
template class MLDSA<ParamSet_87>;