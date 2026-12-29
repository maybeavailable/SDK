#pragma once
#include <type_traits>
#include "units_detail.h"

class TimeDelta {
 public:
  constexpr TimeDelta() : us_(0) {}

  static constexpr TimeDelta Zero() { return TimeDelta(0); }
  static constexpr TimeDelta PlusInfinity() {
    return TimeDelta(units_detail::kPlusInf);
  }
  static constexpr TimeDelta MinusInfinity() {
    return TimeDelta(units_detail::kMinusInf);
  }
  static constexpr TimeDelta Micros(int64_t us) { return TimeDelta(us); }
  static constexpr TimeDelta Millis(int64_t ms) {
    return TimeDelta(units_detail::SatMulSigned(ms, 1000));
  }
  static constexpr TimeDelta Seconds(int64_t s) {
    return TimeDelta(units_detail::SatMulSigned(s, 1'000'000));
  }

  constexpr int64_t us() const { return us_; }
  constexpr int64_t ms() const { return us_ / 1000; }
  constexpr double seconds_double() const {
    return static_cast<double>(us_) / 1e6;
  }
  constexpr double ms_double() const {
    return static_cast<double>(us_) / 1e3;
  }

  constexpr bool IsZero() const { return us_ == 0; }
  constexpr bool IsFinite() const {
    return us_ != units_detail::kPlusInf && us_ != units_detail::kMinusInf;
  }
  constexpr bool IsInfinite() const { return !IsFinite(); }
  constexpr bool IsPlusInfinity() const {
    return us_ == units_detail::kPlusInf;
  }

  constexpr TimeDelta operator+(TimeDelta other) const {
    return TimeDelta(units_detail::SatAddSigned(us_, other.us_));
  }
  constexpr TimeDelta operator-(TimeDelta other) const {
    return TimeDelta(units_detail::SatSubSigned(us_, other.us_));
  }
  constexpr TimeDelta operator-() const {
    if (us_ == units_detail::kMinusInf) {
      return PlusInfinity();
    }
    if (us_ == units_detail::kPlusInf) {
      return MinusInfinity();
    }
    return TimeDelta(-us_);
  }
  constexpr TimeDelta& operator+=(TimeDelta other) {
    us_ = units_detail::SatAddSigned(us_, other.us_);
    return *this;
  }
  constexpr TimeDelta& operator-=(TimeDelta other) {
    us_ = units_detail::SatSubSigned(us_, other.us_);
    return *this;
  }

  template <typename T, std::enable_if_t<std::is_integral_v<T>, int> = 0>
  constexpr TimeDelta operator*(T scalar) const {
    return TimeDelta(
        units_detail::SatMulSigned(us_, static_cast<int64_t>(scalar)));
  }
  template <typename T, std::enable_if_t<std::is_floating_point_v<T>, int> = 0>
  TimeDelta operator*(T scalar) const {
    if (IsInfinite()) {
      if (scalar == T{0}) {
        return Zero();
      }
      const bool neg = (us_ < 0) != (scalar < T{0});
      return neg ? MinusInfinity() : PlusInfinity();
    }
    return TimeDelta(units_detail::RoundClampDouble(
        static_cast<double>(us_) * static_cast<double>(scalar)));
  }
  template <typename T, std::enable_if_t<std::is_integral_v<T>, int> = 0>
  constexpr TimeDelta operator/(T scalar) const {
    const int64_t s = static_cast<int64_t>(scalar);
    if (s == 0) {
      return us_ < 0 ? MinusInfinity() : PlusInfinity();
    }
    if (IsInfinite()) {
      const bool neg = (us_ < 0) != (s < 0);
      return neg ? MinusInfinity() : PlusInfinity();
    }
    return TimeDelta(us_ / s);
  }

  constexpr bool operator==(TimeDelta o) const { return us_ == o.us_; }
  constexpr bool operator!=(TimeDelta o) const { return us_ != o.us_; }
  constexpr bool operator<(TimeDelta o) const { return us_ < o.us_; }
  constexpr bool operator<=(TimeDelta o) const { return us_ <= o.us_; }
  constexpr bool operator>(TimeDelta o) const { return us_ > o.us_; }
  constexpr bool operator>=(TimeDelta o) const { return us_ >= o.us_; }

 private:
  explicit constexpr TimeDelta(int64_t us) : us_(us) {}
  int64_t us_;
};
