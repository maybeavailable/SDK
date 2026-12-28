#pragma once
#include <memory>
#include <mutex>


template <typename T>
class Single{
public:
    static std::shared_ptr<T> GetInstance(){
        std::call_once(once_, []() {
            instance_ = std::shared_ptr<T>(new T());
        });
        return instance_;
    }

private:
    static std::shared_ptr<T> instance_;
    static std::once_flag once_;

protected:
    Single() = default;
    ~Single() = default;
    Single(const Single&) = delete;
    Single& operator=(const Single&) = delete;
};
template <typename T>
std::shared_ptr<T> Single<T>::instance_ = nullptr;

template <typename T>
std::once_flag Single<T>::once_;

