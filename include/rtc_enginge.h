#pragma once

enum class VideoEncodeType {
    H264,
    vp9,
    h265
};

enum class AudioEncodeType {
    AAC,
    OPUS,
    G711
};

enum class TransportType {
    RTCP2P,
    MOQ
};


