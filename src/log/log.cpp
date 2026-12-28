#include "log.h"
#include <algorithm>   // std::count
#include <chrono>      // std::chrono::system_clock、milliseconds
#include <ctime>       // std::time_t、std::tm、localtime_r
#include <filesystem>  // 自动创建日志目录、文件大小
#include <iomanip>     // std::put_time、std::setw、std::setfill
#include <iostream>    // std::cerr
#include <sstream>     // std::ostringstream
#include <string>      // std::string
#ifdef __linux__
#include <pthread.h>   // pthread_setname_np
#endif

namespace {

const char* level_name(RtcLogger::LogLevel level)
{
    switch (level) {
        case RtcLogger::DEBUG:   return "DEBUG";
        case RtcLogger::INFO:    return "INFO";
        case RtcLogger::WARNING: return "WARNING";
        case RtcLogger::ERROR:   return "ERROR";
    }
    return "UNKNOWN";
}

// 适合用于文件名的当前时间，如 20261228_193807_445
std::string file_timestamp()
{
    using namespace std::chrono;

    auto now = system_clock::now();
    auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;

    std::time_t t = system_clock::to_time_t(now);
    std::tm tm{};
    if (localtime_r(&t, &tm) == nullptr) {
        gmtime_r(&t, &tm);
    }

    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y%m%d_%H%M%S")
        << '_'
        << std::setw(3)
        << std::setfill('0')
        << ms.count();

    return oss.str();
}

// 统计已有文件的行数，保证重启后行数切割依然准确
std::size_t count_lines(const std::filesystem::path &path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        return 0;
    }
    std::size_t lines = 0;
    char buffer[4096];
    while (in.read(buffer, sizeof(buffer)) || in.gcount() > 0) {
        lines += static_cast<std::size_t>(
            std::count(buffer, buffer + in.gcount(), '\n'));
    }
    return lines;
}

}  // namespace

std::string get_timestamp()
{
    using namespace std::chrono;

    auto now = system_clock::now();

    auto ms = duration_cast<milliseconds>(
        now.time_since_epoch()
    ) % 1000;

    std::time_t t = system_clock::to_time_t(now);
    std::tm tm{};

    // localtime_r 可能失败（如 t 超出范围），此时退回 UTC
    if (localtime_r(&t, &tm) == nullptr) {
        gmtime_r(&t, &tm);
    }

    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S")
        << '.'
        << std::setw(3)
        << std::setfill('0')
        << ms.count();

    return oss.str();
}

RtcLogger::~RtcLogger()
{
    stop();
}

bool RtcLogger::init(const std::string &log_file_path)
{
    // 可重复初始化：先停掉旧线程并关闭旧文件
    stop();

    // 日志目录不存在时自动创建（失败则交给 open 报错）
    std::error_code ec;
    std::filesystem::path path(log_file_path);
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }

    {
        std::lock_guard<std::mutex> lock(mtx_);
        log_file_path_ = log_file_path;
        log_file_.open(log_file_path_, std::ios::out | std::ios::app);
        if (!log_file_.is_open()) {
            return false;
        }
        current_line_count_ = count_lines(path);
        initialized_ = true;
        stop_flag_.store(false, std::memory_order_release);
    }

    try {
        log_thread_ = std::thread(&RtcLogger::run, this);
    } catch (...) {
        std::lock_guard<std::mutex> lock(mtx_);
        initialized_ = false;
        if (log_file_.is_open()) {
            log_file_.close();
        }
        return false;
    }

#ifdef __linux__
    pthread_setname_np(log_thread_.native_handle(), "rtc-logger");
#endif
    return true;
}

void RtcLogger::stop()
{
    {
        std::lock_guard<std::mutex> lock(mtx_);
        initialized_ = false;
        stop_flag_.store(true, std::memory_order_release);
    }
    cv_.notify_all();

    // 后台线程会先把队列写空再退出
    if (log_thread_.joinable()) {
        log_thread_.join();
    }

    {
        std::lock_guard<std::mutex> lock(mtx_);
        if (log_file_.is_open()) {
            log_file_.flush();
            log_file_.close();
        }
    }
    stop_flag_.store(false, std::memory_order_release);
}

void RtcLogger::set_level(LogLevel level)
{
    min_level_.store(level, std::memory_order_relaxed);
}

bool RtcLogger::should_log(LogLevel level) const
{
    return static_cast<int>(level) >=
           static_cast<int>(min_level_.load(std::memory_order_relaxed));
}

void RtcLogger::set_max_file_lines(std::size_t max_lines)
{
    max_file_lines_.store(max_lines, std::memory_order_relaxed);
}

void RtcLogger::run()
{
    for (;;) {
        std::string message;
        {
            std::unique_lock<std::mutex> lock(mtx_);
            cv_.wait(lock, [this] {
                return stop_flag_.load(std::memory_order_acquire) || !log_queue_.empty();
            });
            if (log_queue_.empty()) {
                // 队列为空且 stop_flag_ 为真：剩余日志已全部写完，退出
                return;
            }
            message = std::move(log_queue_.front());
            log_queue_.pop();
        }
        write_line(message);
    }
}

void RtcLogger::write_line(const std::string &message)
{
    if (!log_file_.is_open()) {
        std::cerr << message << '\n';
        return;
    }
    // 每行 flush，进程崩溃时日志不丢失
    log_file_ << message << '\n' << std::flush;
    if (!log_file_) {
        // 磁盘满等写失败场景：回退到 stderr，避免日志彻底丢失
        std::cerr << message << '\n';
        log_file_.clear();
        return;
    }

    ++current_line_count_;
    const std::size_t limit = max_file_lines_.load(std::memory_order_relaxed);
    if (limit > 0 && current_line_count_ >= limit) {
        rotate_file();
    }
}

void RtcLogger::rotate_file()
{
    log_file_.flush();
    log_file_.close();

    std::error_code ec;
    const std::filesystem::path path(log_file_path_);
    const std::filesystem::path dir = path.parent_path();
    const std::string stem = path.stem().string();
    const std::string ext = path.extension().string();
    const std::string stamp = file_timestamp();

    // 旧日志重命名为 <stem>_<当前时间><ext>，如 log.txt -> log_20261228_193807_445.txt
    std::filesystem::path backup = dir / (stem + "_" + stamp + ext);
    for (int suffix = 1; suffix < 1000 && std::filesystem::exists(backup, ec); ++suffix) {
        backup = dir / (stem + "_" + stamp + "_" + std::to_string(suffix) + ext);
    }

    std::filesystem::rename(path, backup, ec);
    if (ec) {
        // 重命名失败（如权限/占用）时继续以追加方式写原文件，不丢日志
        std::cerr << "rotate log file failed: " << ec.message() << '\n';
    }

    log_file_.open(log_file_path_, std::ios::out | std::ios::app);
    if (!log_file_.is_open()) {
        std::cerr << "reopen log file failed: " << log_file_path_ << '\n';
    }
    current_line_count_ = 0;
}

void RtcLogger::log(LogLevel level, const std::string &message)
{
    logimp(__FILE__, __LINE__, __func__, level, message);
}

void RtcLogger::logimp(const char* file, int line, const char* func, LogLevel level, const std::string &message)
{
    if (!should_log(level)) {
        return;
    }

    std::ostringstream oss;
    oss << "[" << get_timestamp() << "]"
        << "[" << (file ? file : "") << ":" << line << " " << (func ? func : "") << "]"
        << "[";
    oss << level_name(level);
    oss << "] " << message;
    std::string formatted = oss.str();

    {
        std::lock_guard<std::mutex> lock(mtx_);
        if (initialized_) {
            log_queue_.push(std::move(formatted));
        } else {
            // 未初始化（或已 stop）时直接输出到 stderr，避免日志静默丢失
            std::cerr << formatted << '\n';
            return;
        }
    }
    cv_.notify_one();
}

void RtcLogger::logimp(const char* file, int line, const char* func, LogLevel level, const char* message)
{
    logimp(file, line, func, level, std::string(message ? message : ""));
}
