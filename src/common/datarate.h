#pragma once
#include"common.h"
#include"datasize.h"
#include"timedelta.h"

class DataRate {
 public:
  constexpr DataRate() : bps_(0) {}

  static constexpr DataRate Zero() { return DataRate(0); }
  static constexpr DataRate Infinity() {
    return DataRate(units_detail::kPlusInf);
  }
  static constexpr DataRate BitsPerSec(int64_t bps) {
    return DataRate(bps < 0 ? 0 : bps);
  }
  static constexpr DataRate KilobitsPerSec(int64_t kbps) {
    return DataRate(
        kbps <= 0 ? 0 : units_detail::SatMulSigned(kbps, 1000));
  }
  static constexpr DataRate BytesPerSec(int64_t bytes_per_sec) {
    return DataRate(bytes_per_sec <= 0
                        ? 0
                        : units_detail::SatMulSigned(bytes_per_sec, 8));
  }

  constexpr int64_t bps() const { return bps_; }
  constexpr int64_t kbps() const { return bps_ / 1000; }
  constexpr int64_t bytes_per_sec() const { return bps_ / 8; }

  constexpr bool IsZero() const { return bps_ == 0; }
  constexpr bool IsFinite() const {
    return bps_ >= 0 && bps_ != units_detail::kPlusInf;
  }
  constexpr bool IsInfinite() const { return !IsFinite(); }

  DataSize operator*(TimeDelta d) const {
    if (IsInfinite() || !d.IsFinite()) {
      return d.us() <= 0 ? DataSize::Zero() : DataSize::Infinity();
    }
    if (d.us() <= 0 || bps_ <= 0) {
      return DataSize::Zero();
    }
    const double bits = static_cast<double>(bps_) * d.seconds_double();
    return DataSize::Bytes(units_detail::RoundClampDouble(bits / 8.0, 0));
  }
  DataRate operator*(double factor) const {
    if (factor <= 0.0 || std::isnan(factor)) {
      return Zero();
    }
    if (IsInfinite() || std::isinf(factor)) {
      return Infinity();
    }
    return DataRate(
        units_detail::RoundClampDouble(static_cast<double>(bps_) * factor, 0));
  }
  constexpr DataRate operator+(DataRate o) const {
    return DataRate(units_detail::SatAddSigned(bps_, o.bps_));
  }
  constexpr DataRate operator-(DataRate o) const {
    return DataRate(std::max<int64_t>(0, units_detail::SatSubSigned(bps_, o.bps_)));
  }
  constexpr DataRate& operator+=(DataRate o) {
    bps_ = units_detail::SatAddSigned(bps_, o.bps_);
    return *this;
  }

  constexpr bool operator==(DataRate o) const { return bps_ == o.bps_; }
  constexpr bool operator!=(DataRate o) const { return bps_ != o.bps_; }
  constexpr bool operator<(DataRate o) const { return bps_ < o.bps_; }
  constexpr bool operator<=(DataRate o) const { return bps_ <= o.bps_; }
  constexpr bool operator>(DataRate o) const { return bps_ > o.bps_; }
  constexpr bool operator>=(DataRate o) const { return bps_ >= o.bps_; }

 private:
  explicit constexpr DataRate(int64_t bps) : bps_(bps) {}
  int64_t bps_;
};

inline DataRate operator/(DataSize size, TimeDelta duration) {
  if (size.bytes() <= 0) {
    return DataRate::Zero();
  }
  if (!size.IsFinite() || duration.us() <= 0) {
    return DataRate::Infinity();
  }
  if (!duration.IsFinite()) {
    return DataRate::Zero();
  }
  const double bps =
      (static_cast<double>(size.bytes()) * 8e6) / static_cast<double>(duration.us());
  return DataRate::BitsPerSec(units_detail::RoundClampDouble(bps, 0));
}

inline TimeDelta operator/(DataSize size, DataRate rate) {
  if (size.bytes() <= 0) {
    return TimeDelta::Zero();
  }
  if (!size.IsFinite() || rate.bps() <= 0) {
    return TimeDelta::PlusInfinity();
  }
  if (!rate.IsFinite()) {
    return TimeDelta::Zero();
  }
  const double us =
      (static_cast<double>(size.bytes()) * 8e6) / static_cast<double>(rate.bps());
  return TimeDelta::Micros(units_detail::RoundClampDouble(us, 0));
}



