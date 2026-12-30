#pragma once
#include <memory>
#include <mutex>
#include <thread>
#include "ice_types.h"
#include "stun_types.h"
#include "units_detail.h"

enum class VideoEncodeType {
    H264,
    vp9,
    h265
};

enum class AudioEncodeType {
    OPUS,
    AAC
};

enum class TransportType {
    RTCP2P,
    MOQ
};
