#include "rtc_context.h"

RtcContext::~RtcContext()
{
    // 所有队列停止并退出后再析构成员，避免跨队列投递访问已析构的队列。
    work_.stop();
    single_.stop();
    network_.stop();
    work_.join();
    single_.join();
    network_.join();
}
