// SPDX-License-Identifier: Apache-2.0
#include "uims/ike/dh.h"
#include "uims/crypto.h"

#include <mbedtls/bignum.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/ecp.h>

#include <algorithm>
#include <cstring>
#include <vector>

namespace uims::ike {

namespace {

// RFC 3526 MODP primes (big-endian bytes)
constexpr const char* kModp1024Hex =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
    "FFFFFFFFFFFFFFFF";

constexpr const char* kModp2048Hex =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF";

constexpr const char* kModp3072Hex =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";

constexpr const char* kModp4096Hex =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64"
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B"
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C"
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31"
    "43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7"
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA"
    "2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6"
    "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED"
    "1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9"
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199"
    "FFFFFFFFFFFFFFFF";

const char* ModpPrimeHex(DhGroup g) {
    switch (g) {
        case DhGroup::kModp1024: return kModp1024Hex;
        case DhGroup::kModp2048: return kModp2048Hex;
        case DhGroup::kModp3072: return kModp3072Hex;
        case DhGroup::kModp4096: return kModp4096Hex;
        default: return nullptr;
    }
}

bool IsEcpGroup(DhGroup g) {
    return g == DhGroup::kEcp256 || g == DhGroup::kEcp384;
}

mbedtls_ecp_group_id ToMbedEcpId(DhGroup g) {
    switch (g) {
        case DhGroup::kEcp256: return MBEDTLS_ECP_DP_SECP256R1;
        case DhGroup::kEcp384: return MBEDTLS_ECP_DP_SECP384R1;
        default: return MBEDTLS_ECP_DP_NONE;
    }
}

}  // namespace

size_t DhPublicKeySize(uint16_t group) {
    switch (static_cast<DhGroup>(group)) {
        case DhGroup::kModp1024: return 128;
        case DhGroup::kModp2048: return 256;
        case DhGroup::kModp3072: return 384;
        case DhGroup::kModp4096: return 512;
        case DhGroup::kEcp256: return 64;
        case DhGroup::kEcp384: return 96;
    }
    return 0;
}

size_t DhSharedSecretSize(uint16_t group) {
    switch (static_cast<DhGroup>(group)) {
        case DhGroup::kModp1024: return 128;
        case DhGroup::kModp2048: return 256;
        case DhGroup::kModp3072: return 384;
        case DhGroup::kModp4096: return 512;
        case DhGroup::kEcp256: return 32;
        case DhGroup::kEcp384: return 48;
    }
    return 0;
}

bool IsSupportedDhGroup(uint16_t group) {
    return DhPublicKeySize(group) != 0;
}

struct DhKeyPair::Impl {
    DhGroup group = DhGroup::kModp2048;
    bool is_ecp = false;
    std::vector<uint8_t> pub_bytes;

    // MODP state
    mbedtls_mpi modp_p{};
    mbedtls_mpi modp_g{};
    mbedtls_mpi modp_priv{};

    // ECP state
    mbedtls_ecp_group ecp_grp{};
    mbedtls_mpi ecp_priv{};
    mbedtls_ecp_point ecp_pub{};

    Impl() {
        mbedtls_mpi_init(&modp_p);
        mbedtls_mpi_init(&modp_g);
        mbedtls_mpi_init(&modp_priv);
        mbedtls_ecp_group_init(&ecp_grp);
        mbedtls_mpi_init(&ecp_priv);
        mbedtls_ecp_point_init(&ecp_pub);
    }

    ~Impl() {
        mbedtls_mpi_free(&modp_p);
        mbedtls_mpi_free(&modp_g);
        mbedtls_mpi_free(&modp_priv);
        mbedtls_ecp_group_free(&ecp_grp);
        mbedtls_mpi_free(&ecp_priv);
        mbedtls_ecp_point_free(&ecp_pub);
    }
};

DhKeyPair::DhKeyPair(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
DhKeyPair::~DhKeyPair() = default;
DhKeyPair::DhKeyPair(DhKeyPair&&) noexcept = default;
DhKeyPair& DhKeyPair::operator=(DhKeyPair&&) noexcept = default;

uint16_t DhKeyPair::group() const {
    return static_cast<uint16_t>(impl_->group);
}

const std::vector<uint8_t>& DhKeyPair::public_key() const {
    return impl_->pub_bytes;
}

std::unique_ptr<DhKeyPair> DhKeyPair::Generate(DhGroup group, std::string* out_error) {
    if (!IsSupportedDhGroup(static_cast<uint16_t>(group))) {
        if (out_error) *out_error = "unsupported DH group";
        return nullptr;
    }

    auto impl = std::make_unique<Impl>();
    impl->group = group;
    impl->is_ecp = IsEcpGroup(group);

    if (impl->is_ecp) {
        if (mbedtls_ecp_group_load(&impl->ecp_grp, ToMbedEcpId(group)) != 0 ||
            mbedtls_ecdh_gen_public(&impl->ecp_grp, &impl->ecp_priv, &impl->ecp_pub,
                                    &uims::crypto::MbedtlsRngCallback, nullptr) != 0) {
            if (out_error) *out_error = "ECDH key generation failed";
            return nullptr;
        }
        const size_t expected = DhPublicKeySize(static_cast<uint16_t>(group));
        std::vector<uint8_t> uncompressed(1 + expected, 0);
        size_t olen = 0;
        if (mbedtls_ecp_point_write_binary(&impl->ecp_grp, &impl->ecp_pub,
                                           MBEDTLS_ECP_PF_UNCOMPRESSED,
                                           &olen, uncompressed.data(),
                                           uncompressed.size()) != 0 ||
            olen != uncompressed.size() || uncompressed[0] != 0x04) {
            if (out_error) *out_error = "ECDH public point encoding failed";
            return nullptr;
        }
        impl->pub_bytes.assign(uncompressed.begin() + 1, uncompressed.end());
        return std::unique_ptr<DhKeyPair>(new DhKeyPair(std::move(impl)));
    }

    const char* p_hex = ModpPrimeHex(group);
    if (!p_hex || mbedtls_mpi_read_string(&impl->modp_p, 16, p_hex) != 0 ||
        mbedtls_mpi_lset(&impl->modp_g, 2) != 0) {
        if (out_error) *out_error = "MODP group initialization failed";
        return nullptr;
    }

    // Generate 256-bit (32-byte) or 384-bit random exponent < p - 1
    const size_t wire_len = DhPublicKeySize(static_cast<uint16_t>(group));
    const size_t priv_len = std::min<size_t>(wire_len, 48);
    if (mbedtls_mpi_fill_random(&impl->modp_priv, priv_len,
                                &uims::crypto::MbedtlsRngCallback, nullptr) != 0) {
        if (out_error) *out_error = "MODP private key RNG failed";
        return nullptr;
    }
    if (mbedtls_mpi_cmp_int(&impl->modp_priv, 2) < 0) {
        mbedtls_mpi_lset(&impl->modp_priv, 2);
    }

    mbedtls_mpi pub;
    mbedtls_mpi_init(&pub);
    const int exp_rc = mbedtls_mpi_exp_mod(&pub, &impl->modp_g, &impl->modp_priv,
                                           &impl->modp_p, nullptr);
    if (exp_rc != 0) {
        mbedtls_mpi_free(&pub);
        if (out_error) *out_error = "MODP public key exponentiation failed";
        return nullptr;
    }
    impl->pub_bytes.resize(wire_len);
    const int wr_rc = mbedtls_mpi_write_binary(&pub, impl->pub_bytes.data(), wire_len);
    mbedtls_mpi_free(&pub);
    if (wr_rc != 0) {
        if (out_error) *out_error = "MODP public key serialization failed";
        return nullptr;
    }

    return std::unique_ptr<DhKeyPair>(new DhKeyPair(std::move(impl)));
}

bool DhKeyPair::ComputeSharedSecret(std::span<const uint8_t> peer_public_key,
                                    std::vector<uint8_t>* out_secret,
                                    std::string* out_error) const {
    if (!out_secret) {
        if (out_error) *out_error = "out_secret is null";
        return false;
    }
    out_secret->clear();

    const size_t expected_pub = DhPublicKeySize(group());
    const size_t expected_sec = DhSharedSecretSize(group());
    if (peer_public_key.size() != expected_pub) {
        if (out_error) {
            *out_error = "peer DH public key length mismatch (got " +
                         std::to_string(peer_public_key.size()) + ", want " +
                         std::to_string(expected_pub) + ")";
        }
        return false;
    }

    if (impl_->is_ecp) {
        std::vector<uint8_t> prefixed(1 + peer_public_key.size());
        prefixed[0] = 0x04;
        std::copy(peer_public_key.begin(), peer_public_key.end(), prefixed.begin() + 1);

        mbedtls_ecp_point peer_q;
        mbedtls_mpi z;
        mbedtls_ecp_point_init(&peer_q);
        mbedtls_mpi_init(&z);

        bool ok = false;
        if (mbedtls_ecp_point_read_binary(&impl_->ecp_grp, &peer_q,
                                          prefixed.data(), prefixed.size()) == 0 &&
            mbedtls_ecp_check_pubkey(&impl_->ecp_grp, &peer_q) == 0 &&
            mbedtls_ecdh_compute_shared(&impl_->ecp_grp, &z, &peer_q, &impl_->ecp_priv,
                                        &uims::crypto::MbedtlsRngCallback, nullptr) == 0) {
            out_secret->resize(expected_sec);
            ok = (mbedtls_mpi_write_binary(&z, out_secret->data(), expected_sec) == 0);
        } else if (out_error) {
            *out_error = "ECDH shared secret computation or peer pubkey validation failed";
        }

        mbedtls_mpi_free(&z);
        mbedtls_ecp_point_free(&peer_q);
        if (!ok) out_secret->clear();
        return ok;
    }

    mbedtls_mpi peer_pub, p_minus_one, shared;
    mbedtls_mpi_init(&peer_pub);
    mbedtls_mpi_init(&p_minus_one);
    mbedtls_mpi_init(&shared);

    bool ok = false;
    if (mbedtls_mpi_read_binary(&peer_pub, peer_public_key.data(), peer_public_key.size()) == 0 &&
        mbedtls_mpi_sub_int(&p_minus_one, &impl_->modp_p, 1) == 0 &&
        mbedtls_mpi_cmp_int(&peer_pub, 1) > 0 &&
        mbedtls_mpi_cmp_mpi(&peer_pub, &p_minus_one) < 0 &&
        mbedtls_mpi_exp_mod(&shared, &peer_pub, &impl_->modp_priv, &impl_->modp_p, nullptr) == 0) {
        out_secret->resize(expected_sec);
        ok = (mbedtls_mpi_write_binary(&shared, out_secret->data(), expected_sec) == 0);
    } else if (out_error) {
        *out_error = "MODP peer public key invalid or exponentiation failed";
    }

    mbedtls_mpi_free(&shared);
    mbedtls_mpi_free(&p_minus_one);
    mbedtls_mpi_free(&peer_pub);
    if (!ok) out_secret->clear();
    return ok;
}

}  // namespace uims::ike
