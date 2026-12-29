#pragma once
#include "timedelta.h"
#include "units_detail.h"

class Timestamp {
 public:
  constexpr Timestamp() : us_(units_detail::kMinusInf) {}

  static constexpr Timestamp Zero() { return Timestamp(0); }
  static constexpr Timestamp MinusInfinity() {
    return Timestamp(units_detail::kMinusInf);
  }
  static constexpr Timestamp PlusInfinity() {
    return Timestamp(units_detail::kPlusInf);
  }
  static constexpr Timestamp Micros(int64_t us) { return Timestamp(us); }
  static constexpr Timestamp Millis(int64_t ms) {
    return Timestamp(units_detail::SatMulSigned(ms, 1000));
  }
  static constexpr Timestamp Seconds(int64_t s) {
    return Timestamp(units_detail::SatMulSigned(s, 1'000'000));
  }

  constexpr bool IsFinite() const {
    return us_ != units_detail::kMinusInf && us_ != units_detail::kPlusInf;
  }
  constexpr bool IsInfinite() const { return !IsFinite(); }
  constexpr bool IsMinusInfinity() const {
    return us_ == units_detail::kMinusInf;
  }
  constexpr bool IsPlusInfinity() const {
    return us_ == units_detail::kPlusInf;
  }

  constexpr int64_t us() const { return us_; }
  constexpr int64_t ms() const { return us_ / 1000; }

  constexpr Timestamp operator+(TimeDelta d) const {
    return Timestamp(units_detail::SatAddSigned(us_, d.us()));
  }
  constexpr Timestamp operator-(TimeDelta d) const {
    return Timestamp(units_detail::SatSubSigned(us_, d.us()));
  }
  constexpr TimeDelta operator-(Timestamp other) const {
    return TimeDelta::Micros(units_detail::SatSubSigned(us_, other.us_));
  }
  constexpr Timestamp& operator+=(TimeDelta d) {
    us_ = units_detail::SatAddSigned(us_, d.us());
    return *this;
  }

  constexpr bool operator==(Timestamp o) const { return us_ == o.us_; }
  constexpr bool operator!=(Timestamp o) const { return us_ != o.us_; }
  constexpr bool operator<(Timestamp o) const { return us_ < o.us_; }
  constexpr bool operator<=(Timestamp o) const { return us_ <= o.us_; }
  constexpr bool operator>(Timestamp o) const { return us_ > o.us_; }
  constexpr bool operator>=(Timestamp o) const { return us_ >= o.us_; }

 private:
  explicit constexpr Timestamp(int64_t us) : us_(us) {}
  int64_t us_;
};
