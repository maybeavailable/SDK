#pragma once
#include <algorithm>
#include "common.h"




class DataSize {
 public:
  constexpr DataSize() : bytes_(0) {}

  static constexpr DataSize Zero() { return DataSize(0); }
  static constexpr DataSize Infinity() {
    return DataSize(units_detail::kPlusInf);
  }
  static constexpr DataSize Bytes(int64_t bytes) {
    return DataSize(bytes < 0 ? 0 : bytes);
  }

  constexpr int64_t bytes() const { return bytes_; }
  constexpr int64_t bits() const {
    return units_detail::SatMulSigned(bytes_, 8);
  }
  constexpr bool IsZero() const { return bytes_ == 0; }
  constexpr bool IsFinite() const {
    return bytes_ >= 0 && bytes_ != units_detail::kPlusInf;
  }

  constexpr DataSize operator+(DataSize o) const {
    return DataSize(units_detail::SatAddSigned(bytes_, o.bytes_));
  }
  constexpr DataSize operator-(DataSize o) const {
    return DataSize(
        std::max<int64_t>(0, units_detail::SatSubSigned(bytes_, o.bytes_)));
  }
  constexpr DataSize& operator+=(DataSize o) {
    bytes_ = units_detail::SatAddSigned(bytes_, o.bytes_);
    return *this;
  }
  constexpr DataSize& operator-=(DataSize o) {
    bytes_ = std::max<int64_t>(0, units_detail::SatSubSigned(bytes_, o.bytes_));
    return *this;
  }

  constexpr bool operator==(DataSize o) const { return bytes_ == o.bytes_; }
  constexpr bool operator!=(DataSize o) const { return bytes_ != o.bytes_; }
  constexpr bool operator<(DataSize o) const { return bytes_ < o.bytes_; }
  constexpr bool operator<=(DataSize o) const { return bytes_ <= o.bytes_; }
  constexpr bool operator>(DataSize o) const { return bytes_ > o.bytes_; }
  constexpr bool operator>=(DataSize o) const { return bytes_ >= o.bytes_; }

 private:
  explicit constexpr DataSize(int64_t b) : bytes_(b) {}
  int64_t bytes_;
};