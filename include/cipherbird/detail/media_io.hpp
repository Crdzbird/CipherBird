#pragma once
/// Where a carrier is read from and written to: a file path, or bytes held
/// in memory.
///
/// Every carrier parses and writes through std::istream and std::ostream.
/// MediaIn and MediaOut open a file stream for a path, as before, or a
/// stream over the caller's bytes, so the byte entry points share the
/// carriers' parsers and never place a carrier or its payload on disk. A
/// path converts implicitly, so the path entry points read as they did.
/// The input stream reads the caller's bytes in place (no copy) and
/// supports seeking, which the chunked formats use; the output stream
/// appends to the caller's vector.

#include <cstddef>
#include <cstdint>
#include <fstream>
#include <ios>
#include <istream>
#include <memory>
#include <optional>
#include <ostream>
#include <span>
#include <streambuf>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace crypto::detail {

class SpanReadBuf : public std::streambuf {
public:
    explicit SpanReadBuf(std::span<const uint8_t> bytes) noexcept {
        char* begin = const_cast<char*>(reinterpret_cast<const char*>(bytes.data()));
        setg(begin, begin, begin + bytes.size());
    }

protected:
    pos_type seekoff(off_type off, std::ios_base::seekdir dir,
                     std::ios_base::openmode which) override {
        if ((which & std::ios_base::in) == 0) return pos_type(off_type(-1));
        off_type base = 0;
        if (dir == std::ios_base::cur) base = gptr() - eback();
        if (dir == std::ios_base::end) base = egptr() - eback();
        return seek_to(base + off);
    }

    pos_type seekpos(pos_type pos, std::ios_base::openmode which) override {
        if ((which & std::ios_base::in) == 0) return pos_type(off_type(-1));
        return seek_to(off_type(pos));
    }

private:
    pos_type seek_to(off_type target) {
        if (target < 0 || target > egptr() - eback()) return pos_type(off_type(-1));
        setg(eback(), eback() + target, egptr());
        return pos_type(target);
    }
};

class VectorWriteBuf : public std::streambuf {
public:
    explicit VectorWriteBuf(std::vector<uint8_t>& sink) noexcept : sink_(sink) {}

protected:
    int_type overflow(int_type ch) override {
        if (traits_type::eq_int_type(ch, traits_type::eof())) return traits_type::not_eof(ch);
        sink_.push_back(static_cast<uint8_t>(traits_type::to_char_type(ch)));
        return ch;
    }

    std::streamsize xsputn(const char* s, std::streamsize n) override {
        const auto* p = reinterpret_cast<const uint8_t*>(s);
        sink_.insert(sink_.end(), p, p + n);
        return n;
    }

private:
    std::vector<uint8_t>& sink_;
};

class SpanIStream final : private SpanReadBuf, public std::istream {
public:
    explicit SpanIStream(std::span<const uint8_t> bytes)
        : SpanReadBuf(bytes), std::istream(static_cast<SpanReadBuf*>(this)) {}
};

class VectorOStream final : private VectorWriteBuf, public std::ostream {
public:
    explicit VectorOStream(std::vector<uint8_t>& sink)
        : VectorWriteBuf(sink), std::ostream(static_cast<VectorWriteBuf*>(this)) {}
};

/// A carrier to read: a file path or bytes in memory.
class MediaIn {
public:
    MediaIn(std::string path) : name_(std::move(path)) {}
    MediaIn(const char* path) : name_(path ? path : "") {}
    MediaIn(std::string_view path) : name_(path) {}

    /// Reads `bytes` in place; they must outlive every stream opened here.
    [[nodiscard]] static MediaIn of(std::span<const uint8_t> bytes) {
        MediaIn in(std::string("<memory>"));
        in.bytes_ = bytes;
        in.in_memory_ = true;
        return in;
    }

    /// A stream positioned at the start, or at the end for std::ios::ate.
    /// A missing file yields a stream in the failed state.
    [[nodiscard]] std::unique_ptr<std::istream> open(
        std::ios::openmode mode = std::ios::binary) const {
        if (!in_memory_) return std::make_unique<std::ifstream>(name_, mode);
        auto s = std::make_unique<SpanIStream>(bytes_);
        if (mode & std::ios::ate) s->seekg(0, std::ios::end);
        return s;
    }

    /// The whole carrier, or nothing when it cannot be read.
    [[nodiscard]] std::optional<std::vector<uint8_t>> read_all() const {
        if (in_memory_) return std::vector<uint8_t>(bytes_.begin(), bytes_.end());
        std::ifstream f(name_, std::ios::binary | std::ios::ate);
        if (!f) return std::nullopt;
        const std::streamoff size = f.tellg();
        if (size < 0) return std::nullopt;
        std::vector<uint8_t> all(static_cast<std::size_t>(size));
        f.seekg(0);
        f.read(reinterpret_cast<char*>(all.data()), static_cast<std::streamsize>(all.size()));
        if (!f) return std::nullopt;
        return all;
    }

    [[nodiscard]] const std::string& name() const noexcept { return name_; }
    [[nodiscard]] bool in_memory() const noexcept { return in_memory_; }

private:
    std::string name_;
    std::span<const uint8_t> bytes_;
    bool in_memory_ = false;
};

/// A carrier to write: a file path or a vector in memory.
class MediaOut {
public:
    MediaOut(std::string path) : name_(std::move(path)) {}
    MediaOut(const char* path) : name_(path ? path : "") {}
    MediaOut(std::string_view path) : name_(path) {}

    /// Appends to `sink`, which is cleared when a stream is opened.
    [[nodiscard]] static MediaOut into(std::vector<uint8_t>& sink) {
        MediaOut out(std::string("<memory>"));
        out.sink_ = &sink;
        return out;
    }

    /// A stream that replaces the destination's contents.
    [[nodiscard]] std::unique_ptr<std::ostream> open() const {
        if (sink_ == nullptr) return std::make_unique<std::ofstream>(name_, std::ios::binary);
        sink_->clear();
        return std::make_unique<VectorOStream>(*sink_);
    }

    /// Replaces the destination with `bytes`; false when it cannot be written.
    [[nodiscard]] bool write_all(std::span<const uint8_t> bytes) const {
        if (sink_ != nullptr) {
            sink_->assign(bytes.begin(), bytes.end());
            return true;
        }
        std::ofstream f(name_, std::ios::binary);
        if (!f) return false;
        f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        return static_cast<bool>(f);
    }

    [[nodiscard]] const std::string& name() const noexcept { return name_; }

private:
    std::string name_;
    std::vector<uint8_t>* sink_ = nullptr;
};

}
