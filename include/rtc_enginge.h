#pragma once
#include <memory>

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

class RtcContext;

class RtcEngine {
public:
    // 默认创建独立上下文。传入外部上下文时，调用方应确保它比引擎存活得更久。
    RtcEngine();
    explicit RtcEngine(RtcContext& context);

    // 持有上下文的引擎应在其三个队列之外销毁。
    ~RtcEngine();

    RtcContext& context() & { return context_; }

private:
    std::unique_ptr<RtcContext> owned_context_;
    RtcContext& context_;
};
