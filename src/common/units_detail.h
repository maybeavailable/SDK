#pragma once
#include <cstdint>
#include <limits>
#include <cmath>


namespace units_detail {

constexpr int64_t kPlusInf = std::numeric_limits<int64_t>::max();
constexpr int64_t kMinusInf = std::numeric_limits<int64_t>::min();
constexpr int64_t kMaxFinite = kPlusInf - 1;
constexpr int64_t kMinFinite = kMinusInf + 1;

constexpr int64_t ClampFinite(int64_t v) {
  return v >= kPlusInf ? kMaxFinite : (v <= kMinusInf ? kMinFinite : v);
}

constexpr int64_t SatAddSigned(int64_t a, int64_t b) {
  if (a == kPlusInf || b == kPlusInf) {
    return (a == kMinusInf || b == kMinusInf) ? 0 : kPlusInf;
  }
  if (a == kMinusInf || b == kMinusInf) {
    return kMinusInf;
  }
  if (b > 0 && a > kMaxFinite - b) {
    return kPlusInf;
  }
  if (b < 0 && a < kMinFinite - b) {
    return kMinusInf;
  }
  return a + b;
}

constexpr int64_t SatSubSigned(int64_t a, int64_t b) {
  if (b == kPlusInf) {
    return a == kPlusInf ? 0 : kMinusInf;
  }
  if (b == kMinusInf) {
    return a == kMinusInf ? 0 : kPlusInf;
  }
  return SatAddSigned(a, -b);
}

constexpr int64_t SatMulSigned(int64_t a, int64_t b) {
  if (a == 0 || b == 0) {
    return 0;
  }
  if (a == kPlusInf || a == kMinusInf) {
    const bool neg = (a < 0) != (b < 0);
    return neg ? kMinusInf : kPlusInf;
  }
  if (b == kPlusInf || b == kMinusInf) {
    const bool neg = (a < 0) != (b < 0);
    return neg ? kMinusInf : kPlusInf;
  }
  if (a > 0) {
    if (b > 0 && a > kMaxFinite / b) {
      return kPlusInf;
    }
    if (b < 0 && b < kMinFinite / a) {
      return kMinusInf;
    }
  } else {
    if (b > 0 && a < kMinFinite / b) {
      return kMinusInf;
    }
    if (b < 0 && a < kMaxFinite / b) {
      return kPlusInf;
    }
  }
  return a * b;
}

inline int64_t RoundClampDouble(double v, int64_t non_neg_min = kMinFinite) {
  if (std::isnan(v)) {
    return 0;
  }
  constexpr double kMaxD = 9.223372036854774e18;  // 小于 INT64_MAX 的双精度安全上限
  if (v >= kMaxD) {
    return kPlusInf;
  }
  if (v <= -kMaxD) {
    return non_neg_min >= 0 ? non_neg_min : kMinusInf;
  }
  const int64_t r = static_cast<int64_t>(std::llround(v));
  return r < non_neg_min ? non_neg_min : ClampFinite(r);
}

}
