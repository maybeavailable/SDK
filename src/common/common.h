#pragma once
#include <memory>
#include <mutex>
#include <thread>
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
