#pragma once
/// Locked memory for small secrets.
///
/// Locking memory works on whole pages and does not nest: locking a
/// SecureBuffer per allocation cost two system calls (about 1.2 microseconds,
/// fifty times the allocation itself), and unlocking one buffer unlocked
/// every other secret on the same page. SecretPool instead takes 64 KiB
/// chunks, locks each once, and never unlocks them, so the pages hold only
/// secrets for the life of the process. It serves blocks of 16 bytes to
/// 16 KiB (every key, seed and shared secret, post-quantum secret keys
/// included) from per-size free lists. Larger buffers, and small ones once
/// the pool has reached its 4 MiB cap, are locked individually as before.
/// Every block is wiped when it is released.

#include <sodium.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <mutex>
#include <new>

namespace crypto::detail {

class SecretPool {
public:
    static constexpr std::size_t MIN_BLOCK  = 16;
    static constexpr std::size_t MAX_BLOCK  = 16384;
    static constexpr std::size_t CHUNK      = 65536;
    static constexpr std::size_t MAX_CHUNKS = 64;

    /// A block of at least `bytes` bytes from the pool, or nullptr when the
    /// size is outside the pool's range or the pool is full.
    [[nodiscard]] static void* allocate(std::size_t bytes) noexcept {
        SecretPool* pool = instance();
        return pool ? pool->take(bytes) : nullptr;
    }

    /// Returns a block to the pool. False when `p` is not a pool block, in
    /// which case the caller still owns it. The caller wipes it first.
    static bool release(void* p, std::size_t bytes) noexcept {
        SecretPool* pool = instance();
        return pool ? pool->give_back(p, bytes) : false;
    }

private:
    static constexpr std::size_t CLASSES = 11;

    struct FreeBlock { FreeBlock* next; };

    std::mutex                              mu_;
    std::array<FreeBlock*, CLASSES>         free_{};
    std::array<std::uintptr_t, MAX_CHUNKS>  chunks_{};
    std::size_t                             chunk_count_ = 0;
    std::uint8_t*                           cursor_      = nullptr;
    std::size_t                             left_        = 0;

    /// Never destroyed: SecureBuffers in other static objects may be released
    /// after this one would have been.
    static SecretPool* instance() noexcept {
        static SecretPool* const pool = new (std::nothrow) SecretPool();
        return pool;
    }

    static int size_class(std::size_t bytes) noexcept {
        if (bytes > MAX_BLOCK) return -1;
        int c = 0;
        std::size_t size = MIN_BLOCK;
        while (size < bytes) {
            size <<= 1;
            ++c;
        }
        return c;
    }

    void* take(std::size_t bytes) noexcept {
        const int c = size_class(bytes);
        if (c < 0) return nullptr;
        const std::size_t size = MIN_BLOCK << c;
        std::lock_guard<std::mutex> lock(mu_);
        if (FreeBlock* f = free_[c]) {
            free_[c] = f->next;
            f->next = nullptr;
            return f;
        }
        if (left_ < size && !add_chunk()) return nullptr;
        void* p = cursor_;
        cursor_ += size;
        left_ -= size;
        return p;
    }

    bool give_back(void* p, std::size_t bytes) noexcept {
        const int c = size_class(bytes);
        if (c < 0 || p == nullptr) return false;
        const std::uintptr_t base = reinterpret_cast<std::uintptr_t>(p) & ~(std::uintptr_t{CHUNK} - 1);
        std::lock_guard<std::mutex> lock(mu_);
        for (std::size_t i = 0; i < chunk_count_; ++i) {
            if (chunks_[i] != base) continue;
            auto* f = static_cast<FreeBlock*>(p);
            f->next = free_[c];
            free_[c] = f;
            return true;
        }
        return false;
    }

    bool add_chunk() noexcept {
        if (chunk_count_ == MAX_CHUNKS) return false;
        void* m = ::operator new(CHUNK, std::align_val_t{CHUNK}, std::nothrow);
        if (m == nullptr) return false;
        (void)sodium_mlock(m, CHUNK);
        chunks_[chunk_count_++] = reinterpret_cast<std::uintptr_t>(m);
        cursor_ = static_cast<std::uint8_t*>(m);
        left_ = CHUNK;
        return true;
    }
};

/// The allocator of SecureBuffer: pool blocks for small secrets, individually
/// locked heap memory otherwise, and every allocation wiped when released.
template <class T>
struct SecretAllocator {
    using value_type = T;

    SecretAllocator() noexcept = default;
    template <class U>
    SecretAllocator(const SecretAllocator<U>&) noexcept {}

    [[nodiscard]] T* allocate(std::size_t n) {
        if (n > std::numeric_limits<std::size_t>::max() / sizeof(T)) throw std::bad_array_new_length();
        const std::size_t bytes = n * sizeof(T);
        if (void* p = SecretPool::allocate(bytes)) return static_cast<T*>(p);
        void* p = ::operator new(bytes);
        (void)sodium_mlock(p, bytes);
        return static_cast<T*>(p);
    }

    void deallocate(T* p, std::size_t n) noexcept {
        const std::size_t bytes = n * sizeof(T);
        sodium_memzero(p, bytes);
        if (SecretPool::release(p, bytes)) return;
        (void)sodium_munlock(p, bytes);
        ::operator delete(p);
    }

    template <class U>
    bool operator==(const SecretAllocator<U>&) const noexcept { return true; }
};

}
