// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace uims::ike {

enum class DhGroup : uint16_t {
    kModp1024 = 2,
    kModp2048 = 14,
    kModp3072 = 15,
    kModp4096 = 16,
    kEcp256 = 19,
    kEcp384 = 20,
};

size_t DhPublicKeySize(uint16_t group);
size_t DhSharedSecretSize(uint16_t group);
bool IsSupportedDhGroup(uint16_t group);

class DhKeyPair {
public:
    ~DhKeyPair();
    DhKeyPair(DhKeyPair&&) noexcept;
    DhKeyPair& operator=(DhKeyPair&&) noexcept;

    DhKeyPair(const DhKeyPair&) = delete;
    DhKeyPair& operator=(const DhKeyPair&) = delete;

    static std::unique_ptr<DhKeyPair> Generate(DhGroup group, std::string* out_error);

    uint16_t group() const;
    const std::vector<uint8_t>& public_key() const;

    bool ComputeSharedSecret(std::span<const uint8_t> peer_public_key,
                             std::vector<uint8_t>* out_secret,
                             std::string* out_error) const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
    explicit DhKeyPair(std::unique_ptr<Impl> impl);
};

}  // namespace uims::ike
