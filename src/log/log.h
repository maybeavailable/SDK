#pragma once
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <fstream>
#include <memory>
#include <mutex>
#include <queue>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include "common/single.h"

namespace rtc_log_detail {

// 让 printf 风格变参格式化支持 std::string
inline const char* printf_arg(const std::string& s) noexcept { return s.c_str(); }
inline const char* printf_arg(std::string&& s) noexcept { return s.c_str(); }
template <typename T>
T printf_arg(T v) { return v; }

inline std::string format_args(const char* fmt) { return fmt ? std::string(fmt) : std::string(); }

template <typename... Args>
std::string format_args(const char* fmt, Args&&... args)
{
    if (!fmt) {
        return std::string();
    }
    const int size = std::snprintf(nullptr, 0, fmt, printf_arg(args)...);
    if (size <= 0) {
        return std::string(fmt);
    }
    std::string buffer(static_cast<std::size_t>(size) + 1, '\0');
    std::snprintf(buffer.data(), buffer.size(), fmt, printf_arg(args)...);
    buffer.resize(static_cast<std::size_t>(size));
    return buffer;
}

}  // namespace rtc_log_detail

class RtcLogger : public Single<RtcLogger> {
    friend class Single<RtcLogger>;
public:
    enum LogLevel {
        DEBUG = 0,
        INFO = 1,
        WARNING = 2,
        ERROR = 3
    };

    // 流式日志辅助对象：RTCLOG_INFO_S() << "x=" << x;
    class LogStream {
    public:
        LogStream(RtcLogger* logger, const char* file, int line, const char* func, LogLevel level)
            : logger_(logger), file_(file), line_(line), func_(func), level_(level) {}

        LogStream(LogStream&& other) noexcept
            : logger_(other.logger_), file_(other.file_), line_(other.line_), func_(other.func_),
              level_(other.level_), oss_(std::move(other.oss_))
        {
            other.logger_ = nullptr;
        }
        LogStream(const LogStream&) = delete;
        LogStream& operator=(const LogStream&) = delete;

        ~LogStream()
        {
            if (logger_ == nullptr) {
                return;
            }
            try {
                logger_->logimp(file_, line_, func_, level_, oss_.str());
            } catch (...) {
                // 析构函数不能抛出异常
            }
        }

        template <typename T>
        LogStream& operator<<(const T& value)
        {
            if (logger_ != nullptr && logger_->should_log(level_)) {
                oss_ << value;
            }
            return *this;
        }

        // 支持 std::endl / std::hex 等流操纵符
        LogStream& operator<<(std::ostream& (*manip)(std::ostream&))
        {
            if (logger_ != nullptr && logger_->should_log(level_)) {
                oss_ << manip;
            }
            return *this;
        }

    private:
        RtcLogger* logger_;
        const char* file_;
        int line_;
        const char* func_;
        LogLevel level_;
        std::ostringstream oss_;
    };

    // 初始化日志文件并启动后台写线程。可重复调用（会先停止旧线程）。
    // 打开文件失败返回 false。
    bool init(const std::string& log_file_path);

    // 停止后台线程：写完队列中剩余日志、flush 并关闭文件。可重复调用。
    void stop();

    // 设置最低输出等级（低于该等级的日志直接丢弃），默认 INFO。
    void set_level(LogLevel level);

    // 当前等级是否会实际输出
    bool should_log(LogLevel level) const;

    // 单个日志文件的最大行数，默认 2048；写满后将旧文件重命名为
    // <原文件名去扩展名>_<当前时间><扩展名>（如 log_20261228_193807_445.txt），
    // 并新建原日志文件继续写。0 表示不切割。
    void set_max_file_lines(std::size_t max_lines);

    LogStream stream(const char* file, int line, const char* func, LogLevel level)
    {
        return LogStream(this, file, line, func, level);
    }

    void log(LogLevel level/*函数日志等级*/, const std::string& message/*日志内容*/);

    void logimp(const char* file/*函数调用的cpp文件*/, int line/*函数调用的行号*/, const char* func/*函数名*/, LogLevel level/*函数日志等级*/, const std::string& message/*日志内容*/);
    void logimp(const char* file, int line, const char* func, LogLevel level, const char* message);

    // printf 风格变参：logimp(file, line, func, level, "x=%d, s=%s", 1, name)
    template <typename... Args>
    void logimp(const char* file, int line, const char* func, LogLevel level, const char* fmt, Args&&... args)
    {
        logimp(file, line, func, level, rtc_log_detail::format_args(fmt, std::forward<Args>(args)...));
    }

    // 停止线程并释放资源，避免 std::thread 在 joinable 状态下被析构。
    // 必须是 public：shared_ptr 的删除器在标准库上下文中调用 delete。
    ~RtcLogger();

private:
    RtcLogger() = default;

    // 后台线程主循环（仅由 log_thread_ 执行）
    void run();

    // 将一条日志写入文件；写失败时回退到 stderr（仅由 log_thread_ 执行）
    void write_line(const std::string& message);

    // 按行数切割日志文件（仅由 log_thread_ 执行）
    void rotate_file();

    std::mutex mtx_;
    std::condition_variable cv_;
    std::thread log_thread_;
    std::atomic<bool> stop_flag_{false};
    bool initialized_ = false;
    std::atomic<LogLevel> min_level_{INFO};
    std::atomic<std::size_t> max_file_lines_{2048};
    std::size_t current_line_count_ = 0;
    std::string log_file_path_;

    std::queue<std::string> log_queue_;

    std::ofstream log_file_;
};

// ---- 日志宏：在调用点捕获 __FILE__ / __LINE__ / __func__ ----
// 用法：
//   RTCLOG_INFO("hello");
//   RTCLOG_INFO("x=%d, name=%s", x, name.c_str());
//   RTCLOG_ERROR("recv failed: %s", std::string("timeout").c_str());
//   RTCLOG_INFO_S() << "x=" << x << ", y=" << y;
#define RTCLOG(level, ...) \
    RtcLogger::GetInstance()->logimp(__FILE__, __LINE__, __func__, (level), __VA_ARGS__)
#define RTCLOG_DEBUG(...)   RTCLOG(RtcLogger::DEBUG, __VA_ARGS__)
#define RTCLOG_INFO(...)    RTCLOG(RtcLogger::INFO, __VA_ARGS__)
#define RTCLOG_WARNING(...) RTCLOG(RtcLogger::WARNING, __VA_ARGS__)
#define RTCLOG_ERROR(...)   RTCLOG(RtcLogger::ERROR, __VA_ARGS__)

#define RTCLOG_STREAM(level) \
    RtcLogger::GetInstance()->stream(__FILE__, __LINE__, __func__, (level))
#define RTCLOG_DEBUG_S()   RTCLOG_STREAM(RtcLogger::DEBUG)
#define RTCLOG_INFO_S()    RTCLOG_STREAM(RtcLogger::INFO)
#define RTCLOG_WARNING_S() RTCLOG_STREAM(RtcLogger::WARNING)
#define RTCLOG_ERROR_S()   RTCLOG_STREAM(RtcLogger::ERROR)

// 兼容旧宏名
#define RTC_LOG(level, ...)  RTCLOG(level, __VA_ARGS__)
#define RTC_LOG_INFO(...)    RTCLOG_INFO(__VA_ARGS__)
#define RTC_LOG_WARNING(...) RTCLOG_WARNING(__VA_ARGS__)
#define RTC_LOG_ERROR(...)   RTCLOG_ERROR(__VA_ARGS__)
