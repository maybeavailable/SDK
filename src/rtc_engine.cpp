#include "rtc_enginge.h"
#include "rtc_context.h"

RtcEngine::RtcEngine()
    : owned_context_(std::make_unique<RtcContext>()), context_(*owned_context_)
{
}

RtcEngine::RtcEngine(RtcContext& context)
    : context_(context)
{
}

RtcEngine::~RtcEngine() = default;
