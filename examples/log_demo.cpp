#include "log/log.h"
#include <string>
#include <thread>

int main()
{
    auto logger = RtcLogger::GetInstance();

    // 初始化日志文件（相对路径，输出到当前工作目录的 log.txt）
    if (!logger->init("log.txt")) {
        return 1;
    }

    // 默认级别 INFO，DEBUG 不输出
    RTCLOG_DEBUG("这条 DEBUG 默认不会输出, x=%d", 1);
    RTCLOG_INFO("程序启动");
    RTCLOG_INFO("普通消息: hello log");
    RTCLOG_WARNING("警告: 缓冲区使用率 %d%%", 85);

    // printf 风格
    int code = 404;
    std::string reason = "not found";
    RTCLOG_ERROR("请求失败: code=%d reason=%s", code, reason);

    // 流式风格
    RTCLOG_INFO_S() << "流式拼接: code=" << code << ", reason=" << reason;

    // 打开 DEBUG 后再输出
    logger->set_level(RtcLogger::DEBUG);
    RTCLOG_DEBUG("打开 DEBUG 后可见: x=%d", 2);

    // 多线程并发写日志
    std::thread worker([] {
        for (int i = 0; i < 3; ++i) {
            RTCLOG_INFO("工作线程: 第 %d 条", i);
        }
    });
    worker.join();

    // 停止并落盘
    logger->stop();

    // stop 之后的日志回退到 stderr
    RTCLOG_WARNING("stop 之后的日志不会写入 log.txt");
    return 0;
}
